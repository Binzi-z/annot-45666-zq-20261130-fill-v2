package fixture

import (
	"os"
	"testing"
)

func mustNet(t *testing.T, doc string) *Network {
	t.Helper()
	net, err := UnmarshalNetwork([]byte(doc))
	if err != nil {
		t.Fatalf("unmarshal: %v\ninput: %s", err, doc)
	}
	return net
}

// findPair 取出指定禁断对的结论。
func findPair(t *testing.T, rep *Report, src, dst string) PairResult {
	t.Helper()
	for _, p := range rep.Pairs {
		if p.Source == src && p.Target == dst {
			return p
		}
	}
	t.Fatalf("pair %s->%s not found", src, dst)
	return PairResult{}
}

func scenario(p PairResult, fault string) ScenarioResult {
	for _, s := range p.Scenarios {
		if s.FaultGroup == fault {
			return s
		}
	}
	return ScenarioResult{}
}

// TestReferenceSharedPowerNotRobust 复刻发布夹具 reference：两条边探针共享
// 供电组 A，A 组一次故障同时隐去两份关闸证据，隔离证明不成立。
func TestReferenceSharedPowerNotRobust(t *testing.T) {
	net := mustNet(t, `{"edges":[["p","x"],["x","q"]],"probePower":["A","A"],"reported":["closed","closed"]}`)
	rep := Analyze(net)

	if rep.HasContradiction {
		t.Fatal("expected no contradiction")
	}
	if len(rep.FaultGroups) != 1 || rep.FaultGroups[0] != "A" {
		t.Fatalf("fault groups = %v, want [A]", rep.FaultGroups)
	}
	p := findPair(t, rep, "p", "q")
	if p.Robust {
		t.Fatal("shared-power reference must NOT be robust to a single group fault")
	}
	base := scenario(p, "")
	if !base.Evidence.Provable || base.Evidence.Size != 1 {
		t.Fatalf("baseline cut = %+v, want provable size 1", base.Evidence)
	}
	fault := scenario(p, "A")
	if fault.Evidence.Provable {
		t.Fatal("under fault A both closed reports are hidden, separation unprovable")
	}
	if len(fault.HiddenProbes) != 4 {
		t.Fatalf("hidden probes = %v, want all 4 observers hidden", fault.HiddenProbes)
	}
}

// TestBoundarySplitPowerRobust 复刻 boundary：两条边探针分属 A、B，任一单
// 故障都仍有一条边的关闸证据存活，隔离证明鲁棒。
func TestBoundarySplitPowerRobust(t *testing.T) {
	net := mustNet(t, `{"edges":[["p","x"],["x","q"]],"probePower":["A","B"],"reported":["closed","closed"]}`)
	rep := Analyze(net)

	p := findPair(t, rep, "p", "q")
	if !p.Robust {
		t.Fatal("split-power boundary must be robust")
	}
	// 最少需要两个探针：分别来自 A、B，覆盖对方组失联的场景。
	if len(p.MinRobustProbes) != 2 {
		t.Fatalf("min robust probes = %v, want 2", p.MinRobustProbes)
	}
	groups := map[string]bool{}
	for _, name := range p.MinRobustProbes {
		// 探针名形如 e0:from / e1:from；通过候选映射确认两组都被覆盖。
		switch name {
		case "e0:from", "e0:to":
			groups["A"] = true
		case "e1:from", "e1:to":
			groups["B"] = true
		}
	}
	if !groups["A"] || !groups["B"] {
		t.Fatalf("robust probes %v must span both power groups", p.MinRobustProbes)
	}
	// 每个故障场景都应有一个规模为 1 的存活替代断面。
	if got := scenario(p, "A").Evidence.Size; got != 1 {
		t.Fatalf("fault A cut size = %d, want 1", got)
	}
	if got := scenario(p, "B").Evidence.Size; got != 1 {
		t.Fatalf("fault B cut size = %d, want 1", got)
	}
}

// TestUnknownIsNotDisconnected 无报告不能当作已断开：并行的 unknown 边让
// 禁断对保持悲观可达，无法证明隔离。
func TestUnknownIsNotDisconnected(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"e0","from":"p","to":"q","head":{"power":"A","state":"closed"},"tail":{"power":"A","state":"closed"}},
        {"id":"e1","from":"p","to":"q","head":{"power":"B","state":""},"tail":{"power":"B","state":""}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	p := findPair(t, rep, "p", "q")
	if !p.BaselineReachable {
		t.Fatal("unknown parallel edge must keep p->q pessimistically reachable")
	}
	if p.Robust {
		t.Fatal("a network with an unknown carrying path cannot be proven isolated")
	}
	// 补全穷举：存在 unknown 边，最不利补全（视为 open）下仍可达。
	var cc CompletionCheck
	for _, c := range rep.CompletionChecks {
		if c.Source == "p" && c.Target == "q" {
			cc = c
		}
	}
	if cc.Completions != 2 || cc.AllUnreachable || !cc.MatchesCut {
		t.Fatalf("completion check = %+v", cc)
	}
}

// TestContradictionTakesPriority 两端报告 closed 与 open 互斥时，必须优先
// 报告矛盾，且相关禁断对不给隔离结论。
func TestContradictionTakesPriority(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"e0","from":"p","to":"x","head":{"power":"A","state":"closed"},"tail":{"power":"B","state":"open"}},
        {"id":"e1","from":"x","to":"q","head":{"power":"A","state":"closed"},"tail":{"power":"B","state":"closed"}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	if !rep.HasContradiction || len(rep.Contradictions) != 1 {
		t.Fatalf("contradictions = %+v, want exactly one", rep.Contradictions)
	}
	if rep.Contradictions[0].EdgeID != "e0" {
		t.Fatalf("contradiction edge = %s, want e0", rep.Contradictions[0].EdgeID)
	}
	p := findPair(t, rep, "p", "q")
	if !p.SuppressedByContradiction {
		t.Fatal("pair on a contradictory edge must be suppressed")
	}
	// 被抑制的对不应出现任何可证明的隔离断面。
	for _, s := range p.Scenarios {
		if s.Evidence.Provable {
			t.Fatalf("suppressed pair must have no provable cut, got %+v", s.Evidence)
		}
	}
}

// TestReversedEdgesDirectional 方向相反的边不能反向承载：禁断 p->q 但
// 现有边都是 x->p、q->x，则 p 无法到达 q，本就不可达且无需探针。
func TestReversedEdgesDirectional(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"e0","from":"x","to":"p","head":{"power":"A","state":"open"},"tail":{"power":"A","state":"open"}},
        {"id":"e1","from":"q","to":"x","head":{"power":"B","state":"open"},"tail":{"power":"B","state":"open"}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	p := findPair(t, rep, "p", "q")
	if p.BaselineReachable {
		t.Fatal("p must not reach q over reversed-direction edges")
	}
	if !p.Robust {
		t.Fatal("already-unreachable pair is robust under any single fault")
	}
	if len(p.MinRobustProbes) != 0 {
		t.Fatalf("no probe needed for already-unreachable pair, got %v", p.MinRobustProbes)
	}
}

// TestFaultHidesWholeGroupOfReports 一个供电组故障必须隐去该组全部观察器，
// 而只保留其它组的证据。
func TestFaultHidesWholeGroupOfReports(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"e0","from":"p","to":"x","head":{"power":"A","state":"closed"},"tail":{"power":"A","state":"closed"}},
        {"id":"e1","from":"x","to":"q","head":{"power":"B","state":"closed"},"tail":{"power":"B","state":"closed"}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	p := findPair(t, rep, "p", "q")

	a := scenario(p, "A")
	// A 失联后只剩 e1 的关闸证据，断面必须由 e1 单独构成。
	if !contains(a.Evidence.CutEdgeIDs, "e1") || len(a.Evidence.CutEdgeIDs) != 1 {
		t.Fatalf("fault A cut = %v, want [e1]", a.Evidence.CutEdgeIDs)
	}
	for _, probe := range a.Evidence.Probes {
		if probe.PowerGroup != "B" {
			t.Fatalf("surviving probe under fault A must be in group B, got %+v", probe)
		}
	}
}

// TestMinCutSelectsCertifiedEdgesOnly 最小断面只能由被认证为关闸的边构成；
// open 边容量为 INF，永远不应进入断面。
func TestMinCutSelectsCertifiedEdgesOnly(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"open1","from":"p","to":"x","head":{"power":"A","state":"open"},"tail":{"power":"A","state":"open"}},
        {"id":"gate","from":"x","to":"q","head":{"power":"B","state":"closed"},"tail":{"power":"B","state":"closed"}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	p := findPair(t, rep, "p", "q")
	base := scenario(p, "")
	if !base.Evidence.Provable {
		t.Fatalf("baseline should be provable via the closed gate: %+v", base.Evidence)
	}
	if !contains(base.Evidence.CutEdgeIDs, "gate") {
		t.Fatalf("cut %v must contain closed gate edge", base.Evidence.CutEdgeIDs)
	}
	if contains(base.Evidence.CutEdgeIDs, "open1") {
		t.Fatal("an open edge must never be selected into an isolating cut")
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// TestPublishedFixtureEndToEnd 直接加载仓库附带的 fixture.json，确认 reference
// （共享供电）不鲁棒、boundary（拆分供电）鲁棒，与 exercise 表述一致。
func TestPublishedFixtureEndToEnd(t *testing.T) {
	data, err := os.ReadFile("fixture.json")
	if err != nil {
		t.Skipf("fixture.json not available: %v", err)
	}
	cases, err := UnmarshalCaseFile(data)
	if err != nil {
		t.Fatalf("unmarshal case file: %v", err)
	}
	byID := map[string]*Report{}
	for i := range cases {
		byID[cases[i].ID] = Analyze(cases[i].Input)
	}
	ref, ok := byID["reference"]
	if !ok {
		t.Fatal("missing reference case")
	}
	bnd, ok := byID["boundary"]
	if !ok {
		t.Fatal("missing boundary case")
	}
	if ref.Pairs[0].Robust {
		t.Fatal("reference (shared power A) must be non-robust")
	}
	if !bnd.Pairs[0].Robust {
		t.Fatal("boundary (split power A/B) must be robust")
	}
}
