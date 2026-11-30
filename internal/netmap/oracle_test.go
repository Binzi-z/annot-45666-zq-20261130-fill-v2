package netmap

import (
	"testing"
)

// 本文件用“朴素、独立实现”的 oracle 对主引擎做对拍：
//   - 报告可见性、矛盾判定手写；
//   - 未知门控按 2^k 枚举全部补全，BFS 判可达；
//   - 最小割在“已可信阻断边”上用 Edmonds-Karp 重算。
// 主实现走的是 Dinic + 三态门证据，两条代码路径只有结论一致才能通过。

// naiveVisible 返回某故障假设下仍可见的报告（可叠加探针裁剪）。
func naiveVisible(m *Map, fault string, probes map[string]bool) []*Report {
	var out []*Report
	for _, r := range m.Reports {
		ob := m.Observers[r.Observer]
		if fault != "" && ob.PowerGroup == fault {
			continue
		}
		if probes != nil && !r.Enabled && !probes[r.ID] {
			continue
		}
		out = append(out, r)
	}
	return out
}

// naiveGateState 汇总一个门在场景下的可见信息。
type naiveGateState struct {
	hasTrue, hasFalse bool
	forced            bool
	forcedValue       bool
	hasForced         bool
}

// naiveClassify 独立复算单场景单网段对的结论与（isolated 时的）最小割大小。
func naiveClassify(m *Map, s, t int, fault string, probes map[string]bool, forced map[Gate]bool) (string, int) {
	visible := naiveVisible(m, fault, probes)
	states := map[Gate]*naiveGateState{}
	for _, g := range m.AllGates() {
		st := &naiveGateState{}
		if v, ok := forced[g]; ok {
			st.hasForced, st.forced, st.forcedValue = true, true, v
		}
		states[g] = st
	}
	contradiction := false
	for _, r := range visible {
		st := states[r.Gate]
		if st.hasForced {
			continue
		}
		if r.Enabled {
			st.hasTrue = true
		} else {
			st.hasFalse = true
		}
		if st.hasTrue && st.hasFalse {
			contradiction = true
		}
	}
	if contradiction {
		return VerdictContradiction, -1
	}

	// 收集未知门（无可见报告、未强制）。
	var unknown []Gate
	gateOpen := func(g Gate, assignment bool) bool {
		st := states[g]
		if st.hasForced {
			return st.forcedValue
		}
		if st.hasTrue {
			return true // 无矛盾前提下，true 报告可信开门
		}
		if st.hasFalse {
			return false
		}
		return assignment
	}
	for _, g := range m.AllGates() {
		st := states[g]
		if !st.hasForced && !st.hasTrue && !st.hasFalse {
			unknown = append(unknown, g)
		}
	}
	if len(unknown) > 20 {
		panic("朴素 oracle 仅用于未知门 <=20 的小图")
	}

	edgePowerDead := func(e *Edge) bool { return fault != "" && e.PowerGroup == fault }
	edgeTraversable := func(e *Edge, assign uint32) bool {
		if edgePowerDead(e) {
			return false
		}
		for _, side := range e.Gates {
			g := Gate{EdgeID: e.ID, Side: side}
			assignmentBit := false
			for idx, ug := range unknown {
				if ug == g {
					assignmentBit = assign&(1<<uint(idx)) != 0
					break
				}
			}
			if !gateOpen(g, assignmentBit) {
				return false
			}
		}
		return true
	}
	reachable := func(assign uint32) bool {
		n := len(m.Segments)
		adj := make([][]int, n)
		for _, e := range m.Edges {
			if edgeTraversable(e, assign) {
				u := m.SegmentIndex(e.From)
				v := m.SegmentIndex(e.To)
				adj[u] = append(adj[u], v)
			}
		}
		seen := make([]bool, n)
		seen[s] = true
		queue := []int{s}
		for len(queue) > 0 {
			v := queue[0]
			queue = queue[1:]
			for _, w := range adj[v] {
				if !seen[w] {
					seen[w] = true
					queue = append(queue, w)
				}
			}
		}
		return seen[t]
	}

	for assign := uint32(0); assign < 1<<uint(len(unknown)); assign++ {
		if reachable(assign) {
			return VerdictUnverified, -1 // 存在一种补全使路径可用 -> 不可证实
		}
	}

	// 全部补全均不可达：在“已可信阻断边（单位容量）+ 可能开放边（无穷容量）”
	// 的图上独立求最小割。未知边绝不允许从图中删除——那等于把未知当断开。
	certified := make([]bool, len(m.Edges))
	for ei, e := range m.Edges {
		if edgePowerDead(e) {
			certified[ei] = true
			continue
		}
		for _, side := range e.Gates {
			g := Gate{EdgeID: e.ID, Side: side}
			st := states[g]
			if st.hasForced && !st.forcedValue {
				certified[ei] = true
			} else if !st.hasForced && st.hasFalse && !st.hasTrue {
				certified[ei] = true
			}
		}
	}
	return VerdictIsolated, naiveMinCut(m, s, t, certified)
}

const naiveInf = 1_000_000

// naiveMinCut 用 Edmonds-Karp 独立求 s->t 最大流：
// certified 边单位容量（可割），其余边无穷容量（可能开放，不可割）。
// 返回值小于 naiveInf 时即最小隔离断面的边数。
func naiveMinCut(m *Map, s, t int, certified []bool) int {
	n := len(m.Segments)
	type arc struct{ to, rev int }
	g := make([][]arc, n)
	cap := map[[2]int]int{}
	add := func(u, v, c int) {
		key := [2]int{u, v}
		if _, ok := cap[key]; ok { // 平行边：容量叠加
			cap[key] += c
			return
		}
		cap[key] = c
		g[u] = append(g[u], arc{to: v, rev: len(g[v])})
		g[v] = append(g[v], arc{to: u, rev: len(g[u]) - 1})
	}
	for ei, e := range m.Edges {
		c := naiveInf
		if certified[ei] {
			c = 1
		}
		add(m.SegmentIndex(e.From), m.SegmentIndex(e.To), c)
	}
	flow := 0
	for {
		parentV := make([]int, n)
		parentA := make([]int, n)
		for i := range parentV {
			parentV[i] = -1
		}
		parentV[s] = s
		queue := []int{s}
		for len(queue) > 0 && parentV[t] == -1 {
			v := queue[0]
			queue = queue[1:]
			for ai, a := range g[v] {
				if parentV[a.to] != -1 || cap[[2]int{v, a.to}] == 0 {
					continue
				}
				parentV[a.to] = v
				parentA[a.to] = ai
				queue = append(queue, a.to)
			}
		}
		if parentV[t] == -1 {
			break
		}
		// 沿增广路找瓶颈容量并整体推送。
		bottleneck := naiveInf + 1
		for v := t; v != s; v = parentV[v] {
			if c := cap[[2]int{parentV[v], v}]; c < bottleneck {
				bottleneck = c
			}
		}
		for v := t; v != s; v = parentV[v] {
			u := parentV[v]
			cap[[2]int{u, v}] -= bottleneck
			cap[[2]int{v, u}] += bottleneck
		}
		flow += bottleneck
	}
	return flow
}

func loadTestMap(t *testing.T, name string) *Map {
	t.Helper()
	maps, err := LoadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("加载 %s 失败: %v", name, err)
	}
	return maps[0]
}

// TestOracleExhaustiveCompletions 对小图穷举故障 × 网段对，主引擎结论与朴素 oracle 一致。
func TestOracleExhaustiveCompletions(t *testing.T) {
	for _, name := range []string{"small_rich.json", "blackout.json", "contradiction.json"} {
		m := loadTestMap(t, name)
		faults := append([]string{""}, m.FaultGroups()...)
		for _, pair := range m.Forbidden {
			src, dst := m.SegmentIndex(pair[0]), m.SegmentIndex(pair[1])
			for _, fault := range faults {
				wantStatus, wantCut := naiveClassify(m, src, dst, fault, nil, nil)
				sr := m.Evaluate(Scenario{FaultGroup: fault})
				got := m.assessPair(sr, src, dst)
				if got.Status != wantStatus {
					t.Fatalf("%s 对 %v 故障 %q: 主引擎=%s oracle=%s",
						name, pair, fault, got.Status, wantStatus)
				}
				if wantStatus == VerdictIsolated && len(got.Cut) != wantCut {
					t.Fatalf("%s 对 %v 故障 %q: 割大小 主引擎=%d oracle=%d",
						name, pair, fault, len(got.Cut), wantCut)
				}
				if wantStatus == VerdictUnverified && len(got.WitnessPath) == 0 {
					t.Fatalf("%s 对 %v 故障 %q: unverified 却没有见证路径", name, pair, fault)
				}
				if wantStatus == VerdictContradiction && !sr.HasContradiction {
					t.Fatalf("%s 故障 %q: oracle 判矛盾但引擎未报矛盾", name, fault)
				}
			}
		}
	}
}

// TestOracleProbeMinimum 穷举 false 报告子集，对拍最小探针集（单对与全局）。
func TestOracleProbeMinimum(t *testing.T) {
	m := loadTestMap(t, "small_rich.json")
	falseReports := m.falseReports()
	if len(falseReports) > exactProbeLimit {
		t.Fatalf("测试设计要求 false 报告 <= %d，实际 %d", exactProbeLimit, len(falseReports))
	}
	ids := make([]string, len(falseReports))
	for i, r := range falseReports {
		ids[i] = r.ID
	}
	faults := append([]string{""}, m.FaultGroups()...)

	naiveFeasible := func(s, tt int, set map[string]bool) bool {
		for _, fault := range faults {
			status, _ := naiveClassify(m, s, tt, fault, set, nil)
			if status != VerdictIsolated {
				return false
			}
		}
		return true
	}
	naiveMinimum := func(s, tt int) []string {
		n := len(ids)
		for size := 0; size <= n; size++ {
			for mask := 0; mask < 1<<uint(n); mask++ {
				if popcount(uint32(mask)) != size {
					continue
				}
				set := map[string]bool{}
				for i, id := range ids {
					if mask&(1<<uint(i)) != 0 {
						set[id] = true
					}
				}
				if naiveFeasible(s, tt, set) {
					return maskIDs(ids, uint32(mask))
				}
			}
		}
		return nil
	}

	for _, pair := range m.Forbidden {
		s, tt := m.SegmentIndex(pair[0]), m.SegmentIndex(pair[1])
		want := naiveMinimum(s, tt)
		pr := m.EvaluatePair(pair[0], pair[1])
		if !equalStringSets(want, pr.RequiredProbes) {
			t.Fatalf("对 %v 最小探针不一致: oracle=%v 引擎=%v", pair, want, pr.RequiredProbes)
		}
	}

	// 全局最小集：枚举所有子集，找覆盖全部对的最小者。
	pairs := make([][2]int, 0, len(m.Forbidden))
	for _, p := range m.Forbidden {
		pairs = append(pairs, [2]int{m.SegmentIndex(p[0]), m.SegmentIndex(p[1])})
	}
	var globalWant []string
	n := len(ids)
	for size := 0; size <= n && globalWant == nil; size++ {
		for mask := 0; mask < 1<<uint(n); mask++ {
			if popcount(uint32(mask)) != size {
				continue
			}
			set := map[string]bool{}
			for i, id := range ids {
				if mask&(1<<uint(i)) != 0 {
					set[id] = true
				}
			}
			ok := true
			for _, p := range pairs {
				if !naiveFeasible(p[0], p[1], set) {
					ok = false
					break
				}
			}
			if ok {
				globalWant = maskIDs(ids, uint32(mask))
				break
			}
		}
	}
	if !equalStringSets(globalWant, m.MinimumGlobalProbes()) {
		t.Fatalf("全局最小探针不一致: oracle=%v 引擎=%v", globalWant, m.MinimumGlobalProbes())
	}
}

// TestOracleSensitivity 用朴素 oracle 对拍每个门强制翻转后的逐场景结论。
func TestOracleSensitivity(t *testing.T) {
	m := loadTestMap(t, "small_rich.json")
	impacts := m.Sensitivity()
	want := map[string]string{} // key: gate|change|pair|fault -> before->after
	for _, g := range m.AllGates() {
		for _, forced := range []bool{true, false} {
			change := "force-open"
			if !forced {
				change = "force-closed"
			}
			for _, pair := range m.Forbidden {
				s, tt := m.SegmentIndex(pair[0]), m.SegmentIndex(pair[1])
				for _, fault := range append([]string{""}, m.FaultGroups()...) {
					before, _ := naiveClassify(m, s, tt, fault, nil, nil)
					after, _ := naiveClassify(m, s, tt, fault, nil, map[Gate]bool{g: forced})
					key := g.String() + "|" + change + "|" + pair[0] + "->" + pair[1] + "|" + fault
					if before != after {
						want[key] = before + "->" + after
					}
				}
			}
		}
	}
	gotCount := 0
	for _, gi := range impacts {
		change := "force-open"
		if gi.ForceClosed {
			change = "force-closed"
		}
		for _, pi := range gi.AffectedPairs {
			key := gi.Gate.String() + "|" + change + "|" + pi.From + "->" + pi.To + "|" + pi.FaultGroup
			wantVal, ok := want[key]
			if !ok {
				t.Fatalf("引擎多报敏感性影响: %s", key)
			}
			if wantVal != pi.Before+"->"+pi.After {
				t.Fatalf("敏感性变化不符: %s 引擎=%s->%s", key, pi.Before, pi.After)
			}
			gotCount++
		}
	}
	if gotCount != len(want) {
		t.Fatalf("敏感性影响条数不符: oracle=%d 引擎=%d", len(want), gotCount)
	}
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, x := range a {
		seen[x]++
	}
	for _, x := range b {
		seen[x]--
		if seen[x] < 0 {
			return false
		}
	}
	return true
}
