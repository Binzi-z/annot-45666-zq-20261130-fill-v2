package netmap

import (
	"os"
	"testing"
)

// TestSharedPowerVsSeparatePower 复刻 fixture 的对照：
// 两个探针同电源时，一次故障同时隐去两份报告（改由断电充当替代证据）；
// 异电源时任一单故障都至少留下一份探针证据。
func TestSharedPowerVsSeparatePower(t *testing.T) {
	shared, err := LoadSimple(SimpleInput{
		Edges:      [][2]string{{"p", "x"}, {"x", "q"}},
		ProbePower: []string{"A", "A"},
		Reported:   []string{"closed", "closed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	separate, err := LoadSimple(SimpleInput{
		Edges:      [][2]string{{"p", "x"}, {"x", "q"}},
		ProbePower: []string{"A", "B"},
		Reported:   []string{"closed", "closed"},
	})
	if err != nil {
		t.Fatal(err)
	}

	prShared := shared.EvaluatePair("p", "q")
	prSep := separate.EvaluatePair("p", "q")
	if len(prShared.Scenarios) != 2 || len(prSep.Scenarios) != 3 {
		t.Fatalf("场景数错误: shared=%d separate=%d", len(prShared.Scenarios), len(prSep.Scenarios))
	}

	// 共享供电：故障 A 下两条边都断电，断面理由必须是 power-dead（替代证据）。
	faultA := prShared.Scenarios[1]
	if faultA.Status != VerdictIsolated {
		t.Fatalf("共享供电故障 A 应可由断电证实隔离，实际 %s", faultA.Status)
	}
	for _, c := range faultA.Cut {
		if c.Reason != ReasonPowerDead {
			t.Fatalf("共享供电故障 A 的断面应全部为断电证据，出现 %s", c.Reason)
		}
	}

	// 异电源：故障 A 只隐去 r1、关断 e1，但 e2 的 r2 仍可见——
	// 关键语义是“另一个电源的探针证据存活”，无论最小割最终选了哪条等价边。
	faultSepA := prSep.Scenarios[1]
	if faultSepA.Status != VerdictIsolated {
		t.Fatalf("异电源故障 A 应保持 isolated，实际 %s", faultSepA.Status)
	}
	if len(faultSepA.Cut) != 1 {
		t.Fatalf("单链路最小割应为 1，实际 %d", len(faultSepA.Cut))
	}
	srA := separate.Evaluate(Scenario{FaultGroup: "A"})
	e2A := separate.EdgeAssessmentByID(srA, "e2")
	if !e2A.CertifiedClosed() || len(e2A.ClosedGates) == 0 {
		t.Fatal("故障 A 后 e2 的门控关死证据（r2）必须仍然存活")
	}
	// 故障 B 对称：e1 的 r1 存活。
	srB := separate.Evaluate(Scenario{FaultGroup: "B"})
	e1B := separate.EdgeAssessmentByID(srB, "e1")
	if !e1B.CertifiedClosed() || len(e1B.ClosedGates) == 0 {
		t.Fatal("故障 B 后 e1 的门控关死证据（r1）必须仍然存活")
	}
}

// TestUnknownIsNotDisconnected 无报告的门必须按“可能开放”处理：
// 可达路径上的门无报告时，结论是 unverified 而不是 isolated。
func TestUnknownIsNotDisconnected(t *testing.T) {
	m, err := LoadRich([]byte(`{
	  "segments": ["a", "b", "c"],
	  "powerGroups": ["P1"],
	  "edges": [
	    {"id": "e1", "from": "a", "to": "b", "powerGroup": "P1", "gates": ["tail"]},
	    {"id": "e2", "from": "b", "to": "c", "powerGroup": "P1", "gates": ["tail"]}
	  ],
	  "observers": {"ob1": {"powerGroup": ""}},
	  "reports": [
	    {"id": "r1", "observer": "ob1", "gate": {"edge": "e1", "side": "tail"}, "enabled": true}
	  ],
	  "forbiddenPairs": [["a", "c"]]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	pr := m.EvaluatePair("a", "c")
	none := pr.Scenarios[0]
	if none.Status != VerdictUnverified {
		t.Fatalf("可达路径上 e2 门控无报告必须判 unverified，实际 %s", none.Status)
	}
	if len(none.WitnessPath) == 0 {
		t.Fatal("unverified 必须给出可能路径作为解释")
	}
	// 把未知门强制关死：应立刻变成可证实隔离。
	sr := m.Evaluate(Scenario{Forced: map[Gate]bool{{EdgeID: "e2", Side: SideTail}: false}})
	sv := m.assessPair(sr, m.SegmentIndex("a"), m.SegmentIndex("c"))
	if sv.Status != VerdictIsolated {
		t.Fatalf("强制关闸后应 isolated，实际 %s", sv.Status)
	}
}

// TestReverseEdgesDirection 方向相反的边必须按有向边处理：
// 反向边的关闸证据不能保护正向的禁止流向。
func TestReverseEdgesDirection(t *testing.T) {
	m, err := LoadRich([]byte(`{
	  "segments": ["a", "b"],
	  "powerGroups": ["P1"],
	  "edges": [
	    {"id": "fwd", "from": "a", "to": "b", "powerGroup": "P1", "gates": ["tail"]},
	    {"id": "rev", "from": "b", "to": "a", "powerGroup": "P1", "gates": ["tail"]}
	  ],
	  "observers": {"ob1": {"powerGroup": ""}},
	  "reports": [
	    {"id": "r1", "observer": "ob1", "gate": {"edge": "rev", "side": "tail"}, "enabled": false}
	  ],
	  "forbiddenPairs": [["a", "b"], ["b", "a"]]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	ab := m.EvaluatePair("a", "b")
	if ab.Scenarios[0].Status != VerdictUnverified {
		t.Fatalf("正向 a->b 的门无报告，必须 unverified，实际 %s", ab.Scenarios[0].Status)
	}
	ba := m.EvaluatePair("b", "a")
	if ba.Scenarios[0].Status != VerdictIsolated {
		t.Fatalf("反向边有明确关闸证据，b->a 应 isolated，实际 %s", ba.Scenarios[0].Status)
	}
	if len(ba.Scenarios[0].Cut) != 1 || ba.Scenarios[0].Cut[0].EdgeID != "rev" {
		t.Fatalf("b->a 的断面应只含 rev，实际 %+v", ba.Scenarios[0].Cut)
	}
}

// TestBlackoutHidesReportGroup 故障必须同时隐去同一供电组观察器的一整组报告，
// 被隐去的关闸证据不能再用于隔离结论；此时若未知门可成路则判 unverified。
func TestBlackoutHidesReportGroup(t *testing.T) {
	m := loadTestMap(t, "blackout.json")
	pr := m.EvaluatePair("a", "c")
	byFault := map[string]*ScenarioVerdict{}
	for _, sv := range pr.Scenarios {
		byFault[sv.FaultGroup] = sv
	}
	none := byFault[""]
	if none.Status != VerdictIsolated {
		t.Fatalf("无故障时两条关闸证据应使 a->c isolated，实际 %s", none.Status)
	}
	// P1 失联：ob1/ob2 报告同时消失，e1 断电但 e3（P3）门控无报告 -> 可能通路。
	p1 := byFault["P1"]
	if p1.Status != VerdictUnverified {
		t.Fatalf("P1 失联隐去报告组后应 unverified，实际 %s", p1.Status)
	}
	// 见证路径只能走未被可信阻断的边，且起点终点正确。
	if len(p1.WitnessPath) < 2 || p1.WitnessPath[0] != "a" ||
		p1.WitnessPath[len(p1.WitnessPath)-1] != "c" {
		t.Fatalf("见证路径非法: %v", p1.WitnessPath)
	}
	// P3 失联：e2、e3 断电，只剩断电的 e1，隔离由断电证据支持。
	p3 := byFault["P3"]
	if p3.Status != VerdictIsolated {
		t.Fatalf("P3 失联应可由断电证实隔离，实际 %s", p3.Status)
	}
	for _, c := range p3.Cut {
		if c.Reason != ReasonPowerDead {
			t.Fatalf("P3 场景断面应全部断电，出现 %s", c.Reason)
		}
	}
}

// TestContradictionPriority 两个可见报告不能同时成立时，必须优先报矛盾，
// 即便同场景下存在足以成割的关闸证据，也不得给出隔离结论。
func TestContradictionPriority(t *testing.T) {
	m := loadTestMap(t, "contradiction.json")
	pr := m.EvaluatePair("a", "c")
	if !pr.BlockedByContradiction() {
		t.Fatal("网段对应被矛盾标记阻断")
	}
	byFault := map[string]*ScenarioVerdict{}
	for _, sv := range pr.Scenarios {
		byFault[sv.FaultGroup] = sv
	}
	// 无故障：r1/r2 同时可见且互斥 -> 矛盾优先，且不得附带隔离断面。
	none := byFault[""]
	if none.Status != VerdictContradiction {
		t.Fatalf("无故障场景必须是 contradiction，实际 %s", none.Status)
	}
	if len(none.Contradictions) == 0 {
		t.Fatal("矛盾结论必须携带具体报告对")
	}
	if len(none.Cut) != 0 {
		t.Fatal("矛盾优先：不得同时给出隔离断面")
	}
	// P2 不影响观察器（观察器都在 P1），矛盾依旧。
	if byFault["P2"].Status != VerdictContradiction {
		t.Fatalf("P2 故障不影响 P1 观察器，矛盾应保持，实际 %s", byFault["P2"].Status)
	}
	if m.MinimumGlobalProbes() != nil {
		t.Fatal("存在矛盾时全局探针问题不可解，必须返回 nil")
	}
	// P1 失联后两个矛盾观察器同时消失：场景应解除矛盾（由剩余证据重新评估）。
	sr := m.Evaluate(Scenario{FaultGroup: "P1"})
	if sr.HasContradiction {
		t.Fatal("P1 隐去全部矛盾报告后不应再判矛盾")
	}
	if byFault["P1"].Status == VerdictContradiction {
		t.Fatal("P1 场景的网段对结论不得再是 contradiction")
	}
}

// TestFixtureFileCompatibility 直接加载仓库发布的 fixture.json，
// 验证两个用例都能被识别、评估，且共享供电用例的故障场景更少。
func TestFixtureFileCompatibility(t *testing.T) {
	data, err := os.ReadFile("../../fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	maps, err := LoadAny(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(maps) != 2 {
		t.Fatalf("应解析出 2 个用例，实际 %d", len(maps))
	}
	if got := len(maps[0].FaultGroups()); got != 1 {
		t.Fatalf("reference 用例应有 1 个故障组，实际 %d", got)
	}
	if got := len(maps[1].FaultGroups()); got != 2 {
		t.Fatalf("boundary 用例应有 2 个故障组，实际 %d", got)
	}
	for i, m := range maps {
		pr := m.EvaluateAll()[0]
		for _, sv := range pr.Scenarios {
			if sv.Status == VerdictContradiction {
				t.Fatalf("用例 %d 不应有矛盾", i)
			}
		}
	}
}

// TestTopologicallyUnreachablePair 网段对在拓扑上本就不可达时：
// 最小割为空断面、所需探针为空集（精确穷举与全局求解都不得漏解）。
func TestTopologicallyUnreachablePair(t *testing.T) {
	m, err := LoadRich([]byte(`{
	  "segments": ["a", "b", "c"],
	  "powerGroups": ["P1"],
	  "edges": [
	    {"id": "e1", "from": "a", "to": "b", "powerGroup": "P1", "gates": ["tail"]}
	  ],
	  "observers": {"ob1": {"powerGroup": ""}},
	  "reports": [
	    {"id": "r1", "observer": "ob1", "gate": {"edge": "e1", "side": "tail"}, "enabled": true}
	  ],
	  "forbiddenPairs": [["b", "a"], ["b", "c"]]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range m.Forbidden {
		pr := m.EvaluatePair(pair[0], pair[1])
		if !pr.Robust {
			t.Fatalf("不可达网段对 %v 必须稳健", pair)
		}
		if len(pr.RequiredProbes) != 0 {
			t.Fatalf("不可达网段对 %v 不需要探针，实际 %v", pair, pr.RequiredProbes)
		}
		for _, sv := range pr.Scenarios {
			if sv.Status != VerdictIsolated || len(sv.Cut) != 0 {
				t.Fatalf("不可达网段对 %v 故障 %q 应为空断面 isolated，实际 %s/%d",
					pair, sv.FaultGroup, sv.Status, len(sv.Cut))
			}
		}
	}
	if got := m.MinimumGlobalProbes(); len(got) != 0 {
		t.Fatalf("全局最小探针应为空集，实际 %v", got)
	}
}

// TestMinimumCutIsActuallyMinimum 构造菱形双割图，验证断面大小等于边不相交路径数。
func TestMinimumCutIsActuallyMinimum(t *testing.T) {
	m, err := LoadRich([]byte(`{
	  "segments": ["a", "x", "y", "b"],
	  "powerGroups": ["P1"],
	  "edges": [
	    {"id": "ax", "from": "a", "to": "x", "powerGroup": "P1", "gates": ["tail"]},
	    {"id": "ay", "from": "a", "to": "y", "powerGroup": "P1", "gates": ["tail"]},
	    {"id": "xb", "from": "x", "to": "b", "powerGroup": "P1", "gates": ["tail"]},
	    {"id": "yb", "from": "y", "to": "b", "powerGroup": "P1", "gates": ["tail"]}
	  ],
	  "observers": {"ob1": {"powerGroup": ""}},
	  "reports": [
	    {"id": "r1", "observer": "ob1", "gate": {"edge": "ax", "side": "tail"}, "enabled": false},
	    {"id": "r2", "observer": "ob1", "gate": {"edge": "ay", "side": "tail"}, "enabled": false},
	    {"id": "r3", "observer": "ob1", "gate": {"edge": "xb", "side": "tail"}, "enabled": false},
	    {"id": "r4", "observer": "ob1", "gate": {"edge": "yb", "side": "tail"}, "enabled": false}
	  ],
	  "forbiddenPairs": [["a", "b"]]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	sv := m.EvaluatePair("a", "b").Scenarios[0]
	if sv.Status != VerdictIsolated || len(sv.Cut) != 2 {
		t.Fatalf("菱形双路径最小割应为 2，实际 status=%s cut=%d", sv.Status, len(sv.Cut))
	}
}

// TestGlobalProbeSetCoversEveryPair 全局最小探针集必须让每个禁止对在每个故障场景都成立；
// 且它不必等于任何单对最优解（集合覆盖的正常现象），但不得比单对最优解更小。
func TestGlobalProbeSetCoversEveryPair(t *testing.T) {
	m := loadTestMap(t, "small_rich.json")
	global := m.MinimumGlobalProbes()
	if global == nil {
		t.Fatal("small_rich 信息充分，全局探针问题必须可解")
	}
	set := map[string]bool{}
	for _, id := range global {
		set[id] = true
	}
	faults := append([]string{""}, m.FaultGroups()...)
	for _, pair := range m.Forbidden {
		s, tt := m.SegmentIndex(pair[0]), m.SegmentIndex(pair[1])
		for _, fault := range faults {
			if !m.pairIsolatedWithProbes(s, tt, Scenario{FaultGroup: fault, Probes: set}) {
				t.Fatalf("全局探针集 %v 在网段对 %v 故障 %q 下不可行", global, pair, fault)
			}
		}
		pr := m.EvaluatePair(pair[0], pair[1])
		if pr.RequiredProbes != nil && len(global) < len(pr.RequiredProbes) {
			t.Fatalf("全局集大小 %d 不可能小于单对 %v 的最小集 %d",
				len(global), pair, len(pr.RequiredProbes))
		}
	}
}
