package gen

import (
	"testing"
	"time"

	"example.com/defensive/task45666/internal/netmap"
)

// TestGenerateDeterminism 同种子必须逐字段复现，异种子应产生不同地图。
func TestGenerateDeterminism(t *testing.T) {
	p := Params{Segments: 40, EdgeFactor: 2, PowerGroups: 4, ForbiddenPairs: 8, Seed: 7}
	m1, err := Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(m1.Edges) != len(m2.Edges) {
		t.Fatal("同种子边数不一致")
	}
	for i := range m1.Edges {
		a, b := m1.Edges[i], m2.Edges[i]
		if a.ID != b.ID || a.From != b.From || a.To != b.To || a.PowerGroup != b.PowerGroup {
			t.Fatalf("同种子第 %d 条边不一致: %+v vs %+v", i, a, b)
		}
	}
	if len(m1.Reports) != len(m2.Reports) {
		t.Fatal("同种子报告数不一致")
	}
	for i := range m1.Reports {
		a, b := m1.Reports[i], m2.Reports[i]
		if a.ID != b.ID || a.Observer != b.Observer || a.Gate != b.Gate || a.Enabled != b.Enabled {
			t.Fatalf("同种子第 %d 条报告不一致", i)
		}
	}
	m3, err := Generate(Params{Segments: 40, EdgeFactor: 2, PowerGroups: 4, ForbiddenPairs: 8, Seed: 8})
	if err != nil {
		t.Fatal(err)
	}
	diff := false
	for i := range m1.Edges {
		if m1.Edges[i].To != m3.Edges[i].To || m1.Edges[i].PowerGroup != m3.Edges[i].PowerGroup {
			diff = true
			break
		}
	}
	if !diff {
		t.Fatal("异种子地图应存在差异")
	}
}

// TestGeneratedMapFeatures 验证生成器刻意保留的结构性特征。
func TestGeneratedMapFeatures(t *testing.T) {
	m, err := Generate(Params{Segments: 60, EdgeFactor: 2, PowerGroups: 5, ForbiddenPairs: 10, Seed: 11})
	if err != nil {
		t.Fatal(err)
	}
	idx := func(s string) int { return m.SegmentIndex(s) }

	reverse := 0
	for _, e := range m.Edges {
		if idx(e.From) > idx(e.To) {
			reverse++
		}
	}
	if reverse == 0 {
		t.Fatal("生成器应包含方向相反（编号回指）的边")
	}

	// 共享供电：同一电源组上至少有两个观察器。
	obByPower := map[string]int{}
	for _, ob := range m.Observers {
		obByPower[ob.PowerGroup]++
	}
	shared := false
	for _, c := range obByPower {
		if c >= 2 {
			shared = true
		}
	}
	if !shared {
		t.Fatal("生成器应出现两个观察器共享供电")
	}

	// 未知门：报告覆盖率约 80%，门控总数应严格大于被报告门数。
	reportedGates := map[netmap.Gate]bool{}
	for _, r := range m.Reports {
		reportedGates[r.Gate] = true
	}
	if len(reportedGates) >= len(m.AllGates()) {
		t.Fatal("生成器应保留无报告的未知门")
	}
}

// TestLargeMapRunsInBudget 大图冒烟：完整评估 + 敏感性 + 探针在时限内完成。
func TestLargeMapRunsInBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("短模式跳过大图")
	}
	m, err := Generate(Params{Segments: 120, EdgeFactor: 2, PowerGroups: 6, ForbiddenPairs: 20, Seed: 20261201})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	pairs := m.EvaluateAll()
	impacts := m.Sensitivity()
	_ = m.MinimumGlobalProbes()
	if time.Since(start) > 90*time.Second {
		t.Fatalf("大图评估超时: %v", time.Since(start))
	}

	// 结论取值合法；敏感性计数不超过网段对数且与明细一致。
	for _, pr := range pairs {
		for _, sv := range pr.Scenarios {
			switch sv.Status {
			case netmap.VerdictIsolated, netmap.VerdictUnverified, netmap.VerdictContradiction:
			default:
				t.Fatalf("非法结论 %s", sv.Status)
			}
		}
	}
	for _, gi := range impacts {
		if gi.AffectedCount > len(m.Forbidden) {
			t.Fatalf("门 %s 影响对数 %d 超过禁止网段对总数", gi.Gate, gi.AffectedCount)
		}
		distinct := map[[2]string]bool{}
		for _, pi := range gi.AffectedPairs {
			distinct[[2]string{pi.From, pi.To}] = true
			if pi.Before == pi.After {
				t.Fatal("影响明细的前后结论不应相同")
			}
		}
		if len(distinct) != gi.AffectedCount {
			t.Fatalf("门 %s 去重计数 %d 与明细 %d 不符", gi.Gate, gi.AffectedCount, len(distinct))
		}
	}
}

// TestSensitivityIndependentRecheck 抽样若干门，在测试内独立重算翻转影响，
// 与生成器地图上 Sensitivity 的报告逐项核对（不调用被测函数本身）。
func TestSensitivityIndependentRecheck(t *testing.T) {
	m, err := Generate(Params{Segments: 30, EdgeFactor: 2, PowerGroups: 3, ForbiddenPairs: 6, Seed: 23})
	if err != nil {
		t.Fatal(err)
	}
	impacts := m.Sensitivity()
	byKey := map[string]netmap.GateImpact{}
	for _, gi := range impacts {
		change := "force-open"
		if gi.ForceClosed {
			change = "force-closed"
		}
		byKey[gi.Gate.String()+"|"+change] = gi
	}

	gates := m.AllGates()
	if len(gates) < 6 {
		t.Fatal("门控数不足以抽样")
	}
	sample := []netmap.Gate{gates[0], gates[3], gates[len(gates)/2], gates[len(gates)-2]}
	faults := append([]string{""}, m.FaultGroups()...)
	for _, g := range sample {
		for _, forced := range []bool{true, false} {
			change := "force-open"
			if !forced {
				change = "force-closed"
			}
			want := map[[2]string]bool{}
			for _, pair := range m.Forbidden {
				s, tt := m.SegmentIndex(pair[0]), m.SegmentIndex(pair[1])
				for _, fault := range faults {
					before := m.AssessPairStatus(s, tt, netmap.Scenario{FaultGroup: fault})
					after := m.AssessPairStatus(s, tt, netmap.Scenario{
						FaultGroup: fault,
						Forced:     map[netmap.Gate]bool{g: forced},
					})
					if before != after {
						want[[2]string{pair[0], pair[1]}] = true
					}
				}
			}
			gi := byKey[g.String()+"|"+change]
			if gi.AffectedCount != len(want) {
				t.Fatalf("门 %s %s 独立重算影响 %d 对，引擎报 %d 对", g, change, len(want), gi.AffectedCount)
			}
		}
	}
}
