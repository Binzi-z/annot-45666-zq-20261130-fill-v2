package netmap

import "sort"

// exactProbeLimit 控制精确穷举的规模上限：超过则改用贪心。
const exactProbeLimit = 18

// falseReports 返回全部“观察到停用”的报告（隔离探针的候选宇宙），按 ID 排序。
func (m *Map) falseReports() []*Report {
	var out []*Report
	for _, r := range m.Reports {
		if !r.Enabled {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// probeSet 把报告 ID 子集转成 Evaluate 需要的集合形态。
func probeSet(ids []string, mask uint32) map[string]bool {
	set := make(map[string]bool)
	for i, id := range ids {
		if mask&(1<<uint(i)) != 0 {
			set[id] = true
		}
	}
	return set
}

// pairIsolatedWithProbes 判断给定探针集下，网段对在某故障场景中能否被证实隔离。
// 场景本身的矛盾由调用方另行优先上报；这里只做保守连通性判定。
func (m *Map) pairIsolatedWithProbes(s, t int, sc Scenario) bool {
	sr := m.Evaluate(sc)
	if sr.HasContradiction {
		return false
	}
	sv := m.assessPair(sr, s, t)
	return sv.Status == VerdictIsolated
}

// feasibleProbes 判断探针集能否让指定网段对覆盖全部故障场景。
func (m *Map) feasibleProbes(s, t int, faults []string, set map[string]bool) bool {
	for _, fault := range faults {
		if !m.pairIsolatedWithProbes(s, t, Scenario{FaultGroup: fault, Probes: set}) {
			return false
		}
	}
	return true
}

// minimumProbesForPair 求让一对网段在所有场景成立的最小探针集。
// 返回空切片表示“零探针即可”（拓扑不可达）；返回 nil 表示信息不足、不可解。
func (m *Map) minimumProbesForPair(s, t int, faults []string) []string {
	// 空集即可行：网段对在拓扑上本就不可达，不需要任何探针。
	if m.feasibleProbes(s, t, faults, map[string]bool{}) {
		return []string{}
	}
	universe := m.falseReports()
	if len(universe) == 0 {
		return nil
	}
	ids := make([]string, len(universe))
	for i, r := range universe {
		ids[i] = r.ID
	}
	// 全集都不可行 -> 再少的探针更不可能可行。
	if !m.feasibleProbes(s, t, faults, probeSet(ids, ^uint32(0))) {
		return nil
	}
	if len(ids) <= exactProbeLimit {
		return m.exactMinimumProbes(s, t, faults, ids)
	}
	return m.greedyMinimumProbes(s, t, faults, ids)
}

// exactMinimumProbes 按子集大小升序穷举，返回字典序最小的最优解。
func (m *Map) exactMinimumProbes(s, t int, faults []string, ids []string) []string {
	n := len(ids)
	for size := 1; size <= n; size++ {
		var best []string
		var found bool
		for mask := uint32(0); mask < 1<<uint(n); mask++ {
			if popcount(mask) != size {
				continue
			}
			if m.feasibleProbes(s, t, faults, probeSet(ids, mask)) {
				cand := maskIDs(ids, mask)
				if !found || lessStrings(cand, best) {
					best, found = cand, true
				}
			}
		}
		if found {
			return best
		}
	}
	return nil
}

// feasibilityByFault 对固定探针集，每个故障假设只做一次全图评估并复用到所有网段对。
// 返回切片长度等于 faults，元素为该故障下全部网段对是否都被证实隔离。
func (m *Map) feasibilityByFault(pairs [][2]int, faults []string, set map[string]bool) []bool {
	ok := make([]bool, len(faults))
	for fi, fault := range faults {
		sr := m.Evaluate(Scenario{FaultGroup: fault, Probes: set})
		if sr.HasContradiction {
			continue
		}
		allPass := true
		for _, p := range pairs {
			if m.assessPair(sr, p[0], p[1]).Status != VerdictIsolated {
				allPass = false
				break
			}
		}
		ok[fi] = allPass
	}
	return ok
}

// allTrue 判断布尔切片是否全真。
func allTrue(xs []bool) bool {
	for _, x := range xs {
		if !x {
			return false
		}
	}
	return true
}

// greedyMinimumProbes 大规模回退：每轮挑“覆盖仍失败场景最多”的探针，平局取较小 ID。
func (m *Map) greedyMinimumProbes(s, t int, faults []string, ids []string) []string {
	pairs := [][2]int{{s, t}}
	set := map[string]bool{}
	remaining := append([]string(nil), ids...)
	for len(remaining) > 0 {
		if allTrue(m.feasibilityByFault(pairs, faults, set)) {
			break
		}
		bestIdx, bestGain := -1, -1
		for i, id := range remaining {
			set[id] = true
			gain := 0
			for _, pass := range m.feasibilityByFault(pairs, faults, set) {
				if pass {
					gain++
				}
			}
			delete(set, id)
			if gain > bestGain || (gain == bestGain && (bestIdx == -1 || id < remaining[bestIdx])) {
				bestGain, bestIdx = gain, i
			}
		}
		if bestIdx < 0 || bestGain == 0 {
			return nil // 加任何探针都无法推进
		}
		set[remaining[bestIdx]] = true
		remaining = append(remaining[:bestIdx], remaining[bestIdx+1:]...)
	}
	if !allTrue(m.feasibilityByFault(pairs, faults, set)) {
		return nil
	}
	return sortedKeys(set)
}

// MinimumGlobalProbes 求覆盖全部禁止网段对、全部故障场景的最小共享探针集。
// 任一对存在矛盾或信息不足导致全集都不可行时返回 nil。
func (m *Map) MinimumGlobalProbes() []string {
	universe := m.falseReports()
	ids := make([]string, len(universe))
	for i, r := range universe {
		ids[i] = r.ID
	}
	faults := append([]string{""}, m.FaultGroups()...)
	pairs := make([][2]int, 0, len(m.Forbidden))
	for _, p := range m.Forbidden {
		pairs = append(pairs, [2]int{m.SegmentIndex(p[0]), m.SegmentIndex(p[1])})
	}
	feasible := func(set map[string]bool) bool {
		return allTrue(m.feasibilityByFault(pairs, faults, set))
	}
	// 空集即可行：全部禁止对在拓扑上本就不可达，零探针。
	if feasible(map[string]bool{}) {
		return []string{}
	}
	// 全集都不可行且空集也不可行 -> 信息不足或存在矛盾，问题不可解。
	if !feasible(probeSet(ids, ^uint32(0))) {
		return nil
	}
	if len(ids) <= exactProbeLimit {
		n := len(ids)
		for size := 1; size <= n; size++ {
			var best []string
			var found bool
			for mask := uint32(0); mask < 1<<uint(n); mask++ {
				if popcount(mask) != size {
					continue
				}
				if feasible(probeSet(ids, mask)) {
					cand := maskIDs(ids, mask)
					if !found || lessStrings(cand, best) {
						best, found = cand, true
					}
				}
			}
			if found {
				return best
			}
		}
		return nil
	}
	// 贪心回退：按对失败场景的总覆盖增益挑选。
	set := map[string]bool{}
	remaining := append([]string(nil), ids...)
	for len(remaining) > 0 {
		if allTrue(m.feasibilityByFault(pairs, faults, set)) {
			break
		}
		bestIdx, bestGain := -1, -1
		for i, id := range remaining {
			set[id] = true
			gain := 0
			for _, pass := range m.feasibilityByFault(pairs, faults, set) {
				if pass {
					gain++
				}
			}
			delete(set, id)
			if gain > bestGain || (gain == bestGain && (bestIdx == -1 || id < remaining[bestIdx])) {
				bestGain, bestIdx = gain, i
			}
		}
		if bestIdx < 0 || bestGain == 0 {
			return nil
		}
		set[remaining[bestIdx]] = true
		remaining = append(remaining[:bestIdx], remaining[bestIdx+1:]...)
	}
	if !allTrue(m.feasibilityByFault(pairs, faults, set)) {
		return nil
	}
	return sortedKeys(set)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func popcount(m uint32) int {
	c := 0
	for m != 0 {
		m &= m - 1
		c++
	}
	return c
}

func maskIDs(ids []string, mask uint32) []string {
	var out []string
	for i, id := range ids {
		if mask&(1<<uint(i)) != 0 {
			out = append(out, id)
		}
	}
	return out
}

func lessStrings(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}
