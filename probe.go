package fixture

import "sort"

// candProbe 是候选探针：报告 closed 的观察器及其所在供电组、所观察的边。
type candProbe struct {
	probe string
	edge  int
	group string
}

// minRobustProbeSet 求“在每个单故障场景下都能证明隔离”的最少探针集合。
//
// 候选探针只可能是报告 closed 的观察器（open/unknown 无法证明阻断）。
// 小图按探针数从小到大穷举子集，取字典序最小的真正最小集；超过穷举阈值
// 时改用“构造可行集 + 删除归约”，得到包含最小、规模接近最优的集合。
func minRobustProbeSet(net *Network, pr PairResult, contr map[int]bool, src, dst int, exhaustive bool) (probes, cutEdges []string) {
	var cands []candProbe
	seen := map[string]bool{}
	for _, e := range net.Edges {
		for _, o := range []Observer{e.Head, e.Tail} {
			if o.Report == GateClosed && !seen[o.Name] {
				seen[o.Name] = true
				cands = append(cands, candProbe{probe: o.Name, edge: o.EdgeIndex, group: o.PowerGroup})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].probe < cands[j].probe })

	// 场景 = 无故障 + 每个供电组失联。
	groups := append([]string{""}, net.FaultGroups...)

	// feasible 判断在给定探针子集下，每个故障场景是否都仍能断开 src->dst。
	feasible := func(chosen []int) bool {
		for _, fault := range groups {
			certified := map[int]bool{}
			for _, ci := range chosen {
				c := cands[ci]
				if c.group == fault {
					continue // 该探针随故障失联
				}
				certified[c.edge] = true
			}
			if pessimisticReachable(net, certified, src, dst) {
				return false
			}
		}
		return true
	}

	var chosenIdx []int
	if exhaustive && len(cands) <= exhaustiveObserverLimit {
		chosenIdx = exhaustiveSubset(len(cands), feasible)
	} else {
		chosenIdx = constructAndReduce(cands, groups, feasible, net, src, dst)
	}
	if chosenIdx == nil {
		return nil, nil
	}

	cutSet := map[int]bool{}
	for _, ci := range chosenIdx {
		probes = append(probes, cands[ci].probe)
		cutSet[cands[ci].edge] = true
	}
	sort.Strings(probes)
	for ei := range cutSet {
		cutEdges = append(cutEdges, net.Edges[ei].ID)
	}
	sort.Strings(cutEdges)
	return probes, cutEdges
}

// exhaustiveSubset 按规模升序、同规模按字典序枚举子集，返回首个可行子集。
func exhaustiveSubset(n int, feasible func([]int) bool) []int {
	for size := 0; size <= n; size++ {
		for _, combo := range combinations(n, size) {
			if feasible(combo) {
				return combo
			}
		}
	}
	return nil
}

// combinations 生成 C(n,k) 的全部下标组合（字典序）。
func combinations(n, k int) [][]int {
	var out [][]int
	combo := make([]int, k)
	var rec func(start, depth int)
	rec = func(start, depth int) {
		if depth == k {
			out = append(out, append([]int(nil), combo...))
			return
		}
		for i := start; i <= n-(k-depth); i++ {
			combo[depth] = i
			rec(i+1, depth+1)
		}
	}
	rec(0, 0)
	return out
}

// constructAndReduce 是大图（无法全量穷举）下的确定性启发式，给出一个
// 包含最小（inclusion-minimal）的可行探针集：
//
//  1. 构造：对每个故障场景，用该场景仍在线的探针求一次最小隔离断面，把
//     断面上每条边的一个存活观察器纳入集合。所有场景都被覆盖后集合可行。
//  2. 归约：按探针逐个尝试删除，只要删除后仍可行就真的删掉，最终集合里
//     每个探针都不可或缺，规模通常接近、小图上可验证等于真正最小集。
//
// 每步只做一次可达性/最小割判断，复杂度随场景数与候选数多项式增长。
func constructAndReduce(cands []candProbe, groups []string, feasible func([]int) bool,
	net *Network, src, dst int) []int {

	chosen := map[int]bool{}
	for _, fault := range groups {
		certified := map[int]bool{}
		for _, c := range cands {
			if c.group != fault {
				certified[c.edge] = true
			}
		}
		cut := minIsolationCut(net, certified, src, dst)
		if !cut.Separated {
			return nil // 该场景本就无法证明隔离，不存在鲁棒探针集
		}
		for _, ei := range cut.Blocking {
			picked := -1
			for ci, c := range cands {
				if c.edge == ei && c.group != fault {
					picked = ci
					break
				}
			}
			if picked < 0 {
				return nil
			}
			chosen[picked] = true
		}
	}

	// 删除归约：按下标升序遍历，保证结果确定。
	idxs := make([]int, 0, len(chosen))
	for ci := range chosen {
		idxs = append(idxs, ci)
	}
	sort.Ints(idxs)
	for _, ci := range idxs {
		trial := make([]int, 0, len(chosen)-1)
		for other := range chosen {
			if other != ci {
				trial = append(trial, other)
			}
		}
		sort.Ints(trial)
		if feasible(trial) {
			delete(chosen, ci)
		}
	}

	out := make([]int, 0, len(chosen))
	for ci := range chosen {
		out = append(out, ci)
	}
	sort.Ints(out)
	return out
}
