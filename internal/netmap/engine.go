package netmap

import "sort"

// GateEvidence 描述一个门控在当前场景下被采信的依据。
type GateEvidence struct {
	Gate      Gate
	Forced    bool      // 是否被敏感性分析的强制取值覆盖（此时 Reports 为空）
	Enabled   bool      // 强制取值时的状态
	Reports   []*Report // 仍然可见且被探针集保留的报告（按 ID 排序）
	Conflicts bool      // 可见报告对该门同时给出 true 与 false
}

// Open 表示门被可信地打开（仅当存在 enabled=true 报告且无矛盾、无强制关闭）。
func (e GateEvidence) Open() bool {
	if e.Forced {
		return e.Enabled
	}
	if e.Conflicts {
		return false
	}
	for _, r := range e.Reports {
		if r.Enabled {
			return true
		}
	}
	return false
}

// Closed 表示门被可信地关死（强制关闭，或存在 enabled=false 报告且无矛盾）。
// 无报告时既不 Open 也不 Closed——这就是“未知 ≠ 断开”。
func (e GateEvidence) Closed() bool {
	if e.Forced {
		return !e.Enabled
	}
	if e.Conflicts {
		return false
	}
	for _, r := range e.Reports {
		if !r.Enabled {
			return true
		}
	}
	return false
}

// Contradiction 描述同一门控上两个不能同时成立的局部报告。
type Contradiction struct {
	Gate    Gate
	Reports [2]*Report
}

// EdgeAssessment 是一条边在场景中的保守判定。
type EdgeAssessment struct {
	Edge         *Edge
	PowerDead    bool
	ClosedGates  []Gate // 被可信关死的门（含强制关闭）
	OpenGates    []Gate // 被可信打开的门
	UnknownGates []Gate // 无报告/不可见的门
}

// Traversable 表示边被可信地放行：有电且所有门都被可信打开。
func (a EdgeAssessment) Traversable() bool {
	if a.PowerDead {
		return false
	}
	return len(a.ClosedGates) == 0 && len(a.UnknownGates) == 0 && len(a.OpenGates) > 0
}

// CertifiedClosed 表示边被可信地阻断：断电，或至少一个门被可信关死。
func (a EdgeAssessment) CertifiedClosed() bool {
	if a.PowerDead {
		return true
	}
	return len(a.ClosedGates) > 0
}

// Scenario 是一次评估的上下文：一个故障假设 + 可选探针集 + 可选强制门态。
type Scenario struct {
	FaultGroup string          // 空串表示无故障
	Probes     map[string]bool // 非 nil 时，仅这些 false 报告可用作探针证据
	Forced     map[Gate]bool   // 敏感性分析：强制门控取值，覆盖报告
}

func (m *Map) observerVisible(obID, fault string) bool {
	ob := m.Observers[obID]
	if ob == nil {
		return false
	}
	return fault == "" || ob.PowerGroup != fault
}

// Evaluate 在给定场景下评估全图。报告按“故障隐去 + 探针裁剪 + 强制覆盖”过滤。
func (m *Map) Evaluate(sc Scenario) *ScenarioResult {
	res := &ScenarioResult{FaultGroup: sc.FaultGroup}

	gates := m.AllGates()
	evidence := make(map[Gate]*GateEvidence, len(gates))
	for _, g := range gates {
		evidence[g] = &GateEvidence{Gate: g}
	}
	// 强制门态：覆盖一切报告。
	for g, v := range sc.Forced {
		if ev, ok := evidence[g]; ok {
			ev.Forced = true
			ev.Enabled = v
		}
	}

	// 门控报告在 Finalize 时已按 ID 排序，这里按门直接取用，避免全表扫描。
	for _, g := range gates {
		ev := evidence[g]
		if ev.Forced {
			continue
		}
		for _, r := range m.gateReports[g] {
			// 故障组失联：该观察器的整组报告同时被隐去。
			if !m.observerVisible(r.Observer, sc.FaultGroup) {
				continue
			}
			// 探针集裁剪：只有保留下来的 false 断言才是可依赖的隔离证据。
			if sc.Probes != nil && !r.Enabled && !sc.Probes[r.ID] {
				continue
			}
			ev.Reports = append(ev.Reports, r)
		}
	}
	for _, ev := range evidence {
		hasTrue, hasFalse := false, false
		var t, f *Report
		for _, r := range ev.Reports {
			if r.Enabled {
				hasTrue, t = true, r
			} else {
				hasFalse, f = true, r
			}
		}
		if hasTrue && hasFalse {
			ev.Conflicts = true
			res.Contradictions = append(res.Contradictions, Contradiction{
				Gate:    ev.Gate,
				Reports: [2]*Report{t, f},
			})
		}
	}
	sort.Slice(res.Contradictions, func(i, j int) bool {
		return res.Contradictions[i].Gate.String() < res.Contradictions[j].Gate.String()
	})
	res.HasContradiction = len(res.Contradictions) > 0

	res.Assessments = make([]*EdgeAssessment, len(m.Edges))
	for i, e := range m.Edges {
		a := &EdgeAssessment{Edge: e, PowerDead: sc.FaultGroup != "" && e.PowerGroup == sc.FaultGroup}
		for _, side := range e.Gates {
			g := Gate{EdgeID: e.ID, Side: side}
			ev := evidence[g]
			switch {
			case a.PowerDead:
				// 断电边的门态不再影响结论，归入未知仅作展示无意义，直接忽略。
			case ev.Closed():
				a.ClosedGates = append(a.ClosedGates, g)
			case ev.Open():
				a.OpenGates = append(a.OpenGates, g)
			default:
				a.UnknownGates = append(a.UnknownGates, g)
			}
		}
		res.Assessments[i] = a
	}
	res.evidence = evidence
	return res
}

// ScenarioResult 是单场景评估结果。
type ScenarioResult struct {
	FaultGroup       string
	HasContradiction bool
	Contradictions   []Contradiction
	Assessments      []*EdgeAssessment // 与 m.Edges 同序
	evidence         map[Gate]*GateEvidence
}

// Evidence 返回某个门控的证据（不存在返回 nil）。
func (r *ScenarioResult) Evidence(g Gate) *GateEvidence {
	if r.evidence == nil {
		return nil
	}
	return r.evidence[g]
}

// EdgeAssessmentByID 按边 ID 取判定。
func (m *Map) EdgeAssessmentByID(r *ScenarioResult, edgeID string) *EdgeAssessment {
	i := m.EdgeIndex(edgeID)
	if i < 0 {
		return nil
	}
	return r.Assessments[i]
}
