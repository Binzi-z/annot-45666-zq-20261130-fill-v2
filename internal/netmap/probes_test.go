package netmap

import "testing"

// TestGreedyFallbackLargeProbeUniverse 构造超过精确穷举上限的探针宇宙，
// 验证贪心回退仍能给出可行的最小级解。
func TestGreedyFallbackLargeProbeUniverse(t *testing.T) {
	nEdges := exactProbeLimit + 2 // 20 条边 -> 20 个 false 报告，强制走贪心
	m := &Map{Observers: map[string]*Observer{}}
	for i := 0; i <= nEdges; i++ {
		m.Segments = append(m.Segments, segmentName(i))
	}
	ob := &Observer{ID: "ob0", PowerGroup: ""}
	m.Observers[ob.ID] = ob
	for i := 0; i < nEdges; i++ {
		eid := "e" + segmentName(i)
		m.Edges = append(m.Edges, &Edge{
			ID: eid, From: segmentName(i), To: segmentName(i + 1),
			PowerGroup: "", Gates: []GateSide{SideTail},
		})
		m.Reports = append(m.Reports, &Report{
			ID: "r" + segmentName(i), Observer: ob.ID,
			Gate: Gate{EdgeID: eid, Side: SideTail}, Enabled: false,
		})
	}
	m.Forbidden = [][2]string{{segmentName(0), segmentName(nEdges)}}
	if err := m.Finalize(); err != nil {
		t.Fatal(err)
	}
	if len(m.falseReports()) <= exactProbeLimit {
		t.Fatal("测试前提：false 报告数必须超过精确穷举上限")
	}
	got := m.MinimumGlobalProbes()
	if len(got) != 1 {
		t.Fatalf("串联链路最小割为 1，贪心应返回单探针，实际 %d 个: %v", len(got), got)
	}
	// 复核返回的探针集确实让全部场景成立。
	faults := append([]string{""}, m.FaultGroups()...)
	s, tt := 0, nEdges
	for _, fault := range faults {
		set := map[string]bool{}
		for _, id := range got {
			set[id] = true
		}
		if !m.pairIsolatedWithProbes(s, tt, Scenario{FaultGroup: fault, Probes: set}) {
			t.Fatalf("贪心解在故障 %q 下不可行", fault)
		}
	}
}

// TestProbeUniverseOnlyFalseReports 开门报告不得进入探针候选宇宙。
func TestProbeUniverseOnlyFalseReports(t *testing.T) {
	m, err := LoadRich([]byte(`{
	  "segments": ["a", "b"],
	  "powerGroups": [],
	  "edges": [{"id": "e1", "from": "a", "to": "b", "powerGroup": "", "gates": ["tail"]}],
	  "observers": {"ob1": {"powerGroup": ""}},
	  "reports": [
	    {"id": "r-open", "observer": "ob1", "gate": {"edge": "e1", "side": "tail"}, "enabled": true}
	  ],
	  "forbiddenPairs": [["a", "b"]]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.falseReports()) != 0 {
		t.Fatal("没有任何停用报告时探针宇宙必须为空")
	}
	if m.MinimumGlobalProbes() != nil {
		t.Fatal("无可用探针且门可能开放时，问题不可解，应返回 nil")
	}
}

func segmentName(i int) string {
	return "s" + string(rune('a'+i%26)) + itoa(i/26)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
