package fixture

import "sort"

// Contradiction 记录两个不能同时成立的局部报告。
//
// 同一条边的两个端点分别独立记录启用状态。若一端报告 closed（关闸阻断）
// 而另一端报告 open（开闸通行），这两个局部事实互斥、不能同时成立，
// 必须优先报告矛盾，而不是基于其中任何一方给出隔离结论。
type Contradiction struct {
	EdgeID    string    `json:"edgeId"`
	ObserverA string    `json:"observerA"`
	StateA    GateState `json:"stateA"`
	ObserverB string    `json:"observerB"`
	StateB    GateState `json:"stateB"`
	Reason    string    `json:"reason"`
}

// FindContradictions 检查全部“有报告”的观察器，按边归组并检测互斥状态。
// 无报告（GateUnknown）不产生事实，因此不会参与矛盾。
func FindContradictions(net *Network) []Contradiction {
	type fact struct {
		obs Observer
	}
	byEdge := map[int][]fact{}
	for _, o := range net.Observations() {
		byEdge[o.EdgeIndex] = append(byEdge[o.EdgeIndex], fact{obs: Observer{
			Name: o.ObserverName, EdgeIndex: o.EdgeIndex, At: o.At,
			PowerGroup: o.PowerGroup, Report: o.State,
		}})
	}

	edgeIdx := make([]int, 0, len(byEdge))
	for i := range byEdge {
		edgeIdx = append(edgeIdx, i)
	}
	sort.Ints(edgeIdx)

	var out []Contradiction
	for _, ei := range edgeIdx {
		facts := byEdge[ei]
		// 同一边只要出现两种不同的非未知状态即互斥。
		var closed, open []Observer
		for _, f := range facts {
			switch f.obs.Report {
			case GateClosed:
				closed = append(closed, f.obs)
			case GateOpen:
				open = append(open, f.obs)
			}
		}
		if len(closed) > 0 && len(open) > 0 {
			a := closed[0]
			b := open[0]
			out = append(out, Contradiction{
				EdgeID:    net.Edges[ei].ID,
				ObserverA: a.Name,
				StateA:    a.Report,
				ObserverB: b.Name,
				StateB:    b.Report,
				Reason: "edge " + net.Edges[ei].ID + " has mutually exclusive reports: " +
					a.Name + "=closed (blocking) vs " + b.Name + "=open (carrying)",
			})
		}
	}
	return out
}

// ContradictedEdges 返回存在矛盾的边索引集合，便于抑制这些边相关的隔离结论。
func ContradictedEdges(cs []Contradiction, net *Network) map[int]bool {
	m := map[int]bool{}
	for _, c := range cs {
		if i := net.EdgeID(c.EdgeID); i >= 0 {
			m[i] = true
		}
	}
	return m
}
