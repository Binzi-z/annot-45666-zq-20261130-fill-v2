package netmap

import "sort"

// 断面边的阻断原因。
const (
	ReasonPowerDead  = "power-dead"  // 故障组失联，整条边断电
	ReasonGateClosed = "gate-closed" // 至少一个门控被可信关死
)

// CutEdge 是最小隔离断面中的一条边及其证据。
type CutEdge struct {
	EdgeID      string
	From        string
	To          string
	PowerGroup  string
	Reason      string
	ClosedGates []GateEvidence // gate-closed 时每个被关死门控的依据
}

// 网段对在单个场景下的结论等级。
const (
	VerdictContradiction = "contradiction" // 可见报告互相矛盾，优先上报
	VerdictIsolated      = "isolated"      // 保守语义下证实无可用路径
	VerdictUnverified    = "unverified"    // 存在未知门控，无法证实隔离
)

// ScenarioVerdict 是一对禁止网段在某个故障假设下的结论。
type ScenarioVerdict struct {
	FaultGroup     string // 空串表示无故障假设
	Status         string
	Cut            []CutEdge // isolated 时的最小隔离断面
	WitnessPath    []string  // unverified 时仅由“可能开放”边构成的见证路径（网段名）
	Contradictions []Contradiction
}

// PairReport 汇总一对禁止网段跨所有场景的结论与所需探针。
type PairReport struct {
	From           string
	To             string
	Robust         bool // 无矛盾且每个场景均 isolated
	BlockedBy      []Contradiction
	Scenarios      []*ScenarioVerdict
	RequiredProbes []string // 让该对在所有场景成立所需的最小 false 报告集合
}

// witnessPath 用 BFS 在“可能开放”的边上找一条 s->t 路径（边按地图顺序尝试）。
func (m *Map) witnessPath(assess []*EdgeAssessment, s, t int) []string {
	n := len(m.Segments)
	parentNode := make([]int, n)
	parentEdge := make([]int, n)
	for i := range parentNode {
		parentNode[i] = -1
		parentEdge[i] = -1
	}
	parentNode[s] = s
	queue := []int{s}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for ei, e := range m.Edges {
			if m.SegmentIndex(e.From) != v {
				continue
			}
			if assess[ei].CertifiedClosed() {
				continue // 已可信阻断的边不能充当“可能路径”
			}
			w := m.SegmentIndex(e.To)
			if parentNode[w] != -1 {
				continue
			}
			parentNode[w] = v
			parentEdge[w] = ei
			if w == t {
				queue = queue[:0]
				break
			}
			queue = append(queue, w)
		}
	}
	if parentNode[t] == -1 {
		return nil
	}
	var nodes []int
	for v := t; v != s; v = parentNode[v] {
		nodes = append(nodes, v)
		if parentNode[v] == v { // 防御性检查，理论上不会触发
			return nil
		}
	}
	nodes = append(nodes, s)
	for i, j := 0, len(nodes)-1; i < j; i, j = i+1, j-1 {
		nodes[i], nodes[j] = nodes[j], nodes[i]
	}
	out := make([]string, len(nodes))
	for i, v := range nodes {
		out[i] = m.Segments[v]
	}
	return out
}

const infCap = 1_000_000_000

// assessPair 在单场景内评估一对网段，产出结论、最小断面或见证路径。
func (m *Map) assessPair(sr *ScenarioResult, s, t int) *ScenarioVerdict {
	sv := &ScenarioVerdict{FaultGroup: sr.FaultGroup, Status: VerdictIsolated}
	if sr.HasContradiction {
		sv.Status = VerdictContradiction
		sv.Contradictions = append(sv.Contradictions, sr.Contradictions...)
		return sv
	}

	n := len(m.Segments)
	d := newDinic(n)
	var arcs []flowArc
	for ei, e := range m.Edges {
		u := m.SegmentIndex(e.From)
		v := m.SegmentIndex(e.To)
		cap := infCap // 可能开放的边：容量视为无穷，不允许割
		if sr.Assessments[ei].CertifiedClosed() {
			cap = 1 // 已可信阻断的边：单位容量，割它即给出断面
		}
		arcIdx := len(d.graph[u])
		d.addEdge(u, v, cap)
		arcs = append(arcs, flowArc{edgeIdx: ei, from: u, arcIdx: arcIdx})
	}

	flow := d.maxFlow(s, t)
	if flow >= infCap {
		// 最小割只能拿“可能开放”的边凑——未知不能当作断开，结论不可证实。
		sv.Status = VerdictUnverified
		sv.WitnessPath = m.witnessPath(sr.Assessments, s, t)
		return sv
	}

	seen := d.reachableInResidual(s)
	for _, arc := range arcs {
		e := m.Edges[arc.edgeIdx]
		to := m.SegmentIndex(e.To)
		if !seen[arc.from] || seen[to] {
			continue // 非跨 S/T 的弧，不在割上
		}
		fe := d.graph[arc.from][arc.arcIdx]
		if fe.cap != 0 {
			continue // 仍有残量，不是饱和割边
		}
		assess := sr.Assessments[arc.edgeIdx]
		ce := CutEdge{
			EdgeID:     e.ID,
			From:       e.From,
			To:         e.To,
			PowerGroup: e.PowerGroup,
		}
		if assess.PowerDead {
			ce.Reason = ReasonPowerDead
		} else {
			ce.Reason = ReasonGateClosed
			for _, g := range assess.ClosedGates {
				ev := sr.Evidence(g)
				if ev != nil {
					ce.ClosedGates = append(ce.ClosedGates, *ev)
				}
			}
			sort.Slice(ce.ClosedGates, func(i, j int) bool {
				return ce.ClosedGates[i].Gate.String() < ce.ClosedGates[j].Gate.String()
			})
		}
		sv.Cut = append(sv.Cut, ce)
	}
	sort.Slice(sv.Cut, func(i, j int) bool { return sv.Cut[i].EdgeID < sv.Cut[j].EdgeID })
	return sv
}

// BlockedByContradiction 表示该网段对在至少一个场景下被报告矛盾阻断。
func (pr *PairReport) BlockedByContradiction() bool { return len(pr.BlockedBy) > 0 }

// EvaluatePair 跨“无故障 + 每个单故障组”场景评估一对禁止网段。
func (m *Map) EvaluatePair(from, to string) *PairReport {
	s, t := m.SegmentIndex(from), m.SegmentIndex(to)
	pr := &PairReport{From: from, To: to, Robust: true}
	faults := append([]string{""}, m.FaultGroups()...)
	for _, fault := range faults {
		sr := m.Evaluate(Scenario{FaultGroup: fault})
		sv := m.assessPair(sr, s, t)
		pr.Scenarios = append(pr.Scenarios, sv)
		if sv.Status == VerdictContradiction {
			pr.BlockedBy = append(pr.BlockedBy, sv.Contradictions...)
		}
		if sv.Status != VerdictIsolated {
			pr.Robust = false
		}
	}
	pr.RequiredProbes = m.minimumProbesForPair(s, t, faults)
	return pr
}

// AssessPairStatus 在给定场景下直接返回网段对的结论等级，供外部复核使用。
func (m *Map) AssessPairStatus(s, t int, sc Scenario) string {
	return m.assessPair(m.Evaluate(sc), s, t).Status
}

// EvaluateAll 评估全部禁止网段对，顺序与地图声明一致。
func (m *Map) EvaluateAll() []*PairReport {
	out := make([]*PairReport, 0, len(m.Forbidden))
	for _, pair := range m.Forbidden {
		out = append(out, m.EvaluatePair(pair[0], pair[1]))
	}
	return out
}
