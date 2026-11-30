package netmap

import "sort"

// GateImpact 描述单个门控被强制改变后对禁止网段对的影响。
type GateImpact struct {
	Gate          Gate
	ForceOpen     bool // 强制开门（取未知门控的乐观补全）
	ForceClosed   bool // 强制关闸（把门钉死为默认关闭）
	AffectedPairs []PairImpact
	AffectedCount int // 受影响的去重网段对数
}

// PairImpact 是某网段对在某个故障假设下、门控强制前后的结论变化。
type PairImpact struct {
	From       string
	To         string
	FaultGroup string // 空串=无故障场景
	Before     string
	After      string
}

// Sensitivity 对每个门控分别做“强制开门/强制关闸”实验：
// 逐故障假设比较强制前后的网段对结论，统计受影响的禁止网段对数。
//
// 这是大图主测项：每次只翻转一条状态，定位单点状态变化的爆炸半径。
// 强制值覆盖该门的全部报告；若门所在边在该故障下已断电，则强制无效果，
// 前后结论必然相同，不会产生影响记录。
//
// 复杂度控制：基准场景与每个“故障×门×翻转”场景各只评估一次，
// 评估结果复用到全部网段对，避免按网段对重复重建全图证据。
func (m *Map) Sensitivity() []GateImpact {
	type pairIdx struct{ s, t int }
	var pairs []pairIdx
	for _, p := range m.Forbidden {
		pairs = append(pairs, pairIdx{m.SegmentIndex(p[0]), m.SegmentIndex(p[1])})
	}
	faults := append([]string{""}, m.FaultGroups()...)
	gates := m.AllGates()

	// 基准结论：fault -> pair -> status，一次评估覆盖所有网段对。
	baseStatus := make([]map[[2]int]string, len(faults))
	baseResults := make([]*ScenarioResult, len(faults))
	for fi, fault := range faults {
		sr := m.Evaluate(Scenario{FaultGroup: fault})
		baseResults[fi] = sr
		baseStatus[fi] = map[[2]int]string{}
		for _, p := range pairs {
			baseStatus[fi][[2]int{p.s, p.t}] = m.assessPair(sr, p.s, p.t).Status
		}
	}

	out := make([]GateImpact, 0, len(gates)*2)
	for _, g := range gates {
		for _, forced := range []bool{true, false} {
			gi := GateImpact{Gate: g, ForceOpen: forced, ForceClosed: !forced}
			distinctPairs := map[[2]string]bool{}
			for fi, fault := range faults {
				// 门所在边在该故障下已断电：强制任何门态都不改变边判定。
				if edge := m.Edges[m.EdgeIndex(g.EdgeID)]; fault != "" && edge.PowerGroup == fault {
					continue
				}
				sr := m.Evaluate(Scenario{FaultGroup: fault, Forced: map[Gate]bool{g: forced}})
				for _, p := range pairs {
					key := [2]int{p.s, p.t}
					before := baseStatus[fi][key]
					after := m.assessPair(sr, p.s, p.t).Status
					if before != after {
						gi.AffectedPairs = append(gi.AffectedPairs, PairImpact{
							From:       m.Segments[p.s],
							To:         m.Segments[p.t],
							FaultGroup: fault,
							Before:     before,
							After:      after,
						})
						distinctPairs[[2]string{m.Segments[p.s], m.Segments[p.t]}] = true
					}
				}
			}
			sort.Slice(gi.AffectedPairs, func(i, j int) bool {
				a, b := gi.AffectedPairs[i], gi.AffectedPairs[j]
				if a.From != b.From {
					return a.From < b.From
				}
				if a.To != b.To {
					return a.To < b.To
				}
				return a.FaultGroup < b.FaultGroup
			})
			gi.AffectedCount = len(distinctPairs)
			out = append(out, gi)
		}
	}
	return out
}
