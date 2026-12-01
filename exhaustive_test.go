package fixture

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// bruteReachable 独立实现一遍可达性（不依赖生产代码的 pessimisticReachable），
// 供穷举交叉校验使用。
func bruteReachable(net *Network, blocked map[int]bool, src, dst int) bool {
	adj := make([][]int, len(net.Nodes))
	for i, e := range net.Edges {
		if blocked[i] {
			continue
		}
		adj[net.NodeID(e.From)] = append(adj[net.NodeID(e.From)], net.NodeID(e.To))
	}
	seen := map[int]bool{src: true}
	queue := []int{src}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if v == dst {
			return true
		}
		for _, w := range adj[v] {
			if !seen[w] {
				seen[w] = true
				queue = append(queue, w)
			}
		}
	}
	return false
}

// TestBruteForceFaultAndCompletion 用全量穷举交叉验证小图：
//   - 每个单故障场景下，割算法的 Provable 必须等于“移除认证阻断边后不可达”；
//   - 所有 unknown 补全里的最不利世界必须与悲观判定一致。
func TestBruteForceFaultAndCompletion(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"e0","from":"p","to":"x","head":{"power":"A","state":"open"},"tail":{"power":"A","state":"open"}},
        {"id":"e1","from":"x","to":"q","head":{"power":"A","state":""},"tail":{"power":"B","state":""}},
        {"id":"e2","from":"p","to":"q","head":{"power":"C","state":"closed"},"tail":{"power":"C","state":"closed"}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	p := findPair(t, rep, "p", "q")
	src, dst := net.NodeID("p"), net.NodeID("q")

	groups := append([]string{""}, net.FaultGroups...)
	for _, fault := range groups {
		certified := certifiedClosed(net, fault)
		wantReachable := bruteReachable(net, certified, src, dst)
		sr := scenario(p, fault)
		if sr.Evidence.Provable == wantReachable {
			t.Fatalf("fault %q: provable=%v but brute reachable=%v", fault, sr.Evidence.Provable, wantReachable)
		}
		// 若可证明，断面上的每条边都必须是认证阻断边，且移除后确实不可达。
		if sr.Evidence.Provable {
			cutBlocked := map[int]bool{}
			for _, id := range sr.Evidence.CutEdgeIDs {
				ei := net.EdgeID(id)
				if !certified[ei] {
					t.Fatalf("fault %q: cut edge %s is not certified", fault, id)
				}
				cutBlocked[ei] = true
			}
			if bruteReachable(net, cutBlocked, src, dst) {
				t.Fatalf("fault %q: reported cut %v does not actually separate", fault, sr.Evidence.CutEdgeIDs)
			}
		}
	}

	// unknown 边 e1 位于可通行路径 p->x->q 上（e0 为 open）。枚举其两种
	// 补全，确认最不利（e1=open）下仍可经 e0,e1 到达 q，与悲观基线一致。
	var unknownIdx []int
	for i, e := range net.Edges {
		if e.Head.Report == GateUnknown && e.Tail.Report == GateUnknown {
			unknownIdx = append(unknownIdx, i)
		}
	}
	if len(unknownIdx) != 1 {
		t.Fatalf("want exactly one unknown edge, got %d", len(unknownIdx))
	}
	knownClosed := certifiedClosed(net, "")
	worst := map[int]bool{}
	for ei := range knownClosed {
		worst[ei] = true // unknown 边保持可通行（不加入 blocked）
	}
	if !bruteReachable(net, worst, src, dst) {
		t.Fatal("worst-case completion (unknown=open) should remain reachable via e0,e1")
	}
	// 悲观基线也必须判为可达，且因此无法证明隔离。
	if !p.BaselineReachable || p.Robust {
		t.Fatalf("unknown carrying path must keep pair reachable/non-robust: %+v", p)
	}
}

// TestExhaustiveProbeMinimality 独立穷举所有探针子集，验证生产代码给出的
// 鲁棒最小探针集确实规模最小且可行。
func TestExhaustiveProbeMinimality(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"e0","from":"p","to":"x","head":{"power":"A","state":"closed"},"tail":{"power":"A","state":"closed"}},
        {"id":"e1","from":"x","to":"q","head":{"power":"B","state":"closed"},"tail":{"power":"B","state":"closed"}}
      ],
      "forbidden":[["p","q"]]}`)
	rep := Analyze(net)
	p := findPair(t, rep, "p", "q")
	src, dst := net.NodeID("p"), net.NodeID("q")

	// 收集全部 closed 探针。
	type probe struct {
		name  string
		edge  int
		group string
	}
	var all []probe
	for _, e := range net.Edges {
		for _, o := range []Observer{e.Head, e.Tail} {
			if o.Report == GateClosed {
				all = append(all, probe{o.Name, o.EdgeIndex, o.PowerGroup})
			}
		}
	}

	groups := append([]string{""}, net.FaultGroups...)
	feasible := func(chosen []probe) bool {
		for _, fault := range groups {
			blocked := map[int]bool{}
			for _, c := range chosen {
				if c.group != fault {
					blocked[c.edge] = true
				}
			}
			if bruteReachable(net, blocked, src, dst) {
				return false
			}
		}
		return true
	}

	// 找暴力最小可行规模。
	minSize := -1
	for k := 0; k <= len(all); k++ {
		found := false
		for _, combo := range combinations(len(all), k) {
			chosen := make([]probe, 0, k)
			for _, ci := range combo {
				chosen = append(chosen, all[ci])
			}
			if feasible(chosen) {
				found = true
				break
			}
		}
		if found {
			minSize = k
			break
		}
	}
	if minSize < 0 {
		t.Fatal("no feasible robust probe set exists")
	}
	if len(p.MinRobustProbes) != minSize {
		t.Fatalf("produced %d probes but brute-force minimum is %d", len(p.MinRobustProbes), minSize)
	}
}

// TestImpactEngineMatchesBruteForce 快速影响引擎必须与“逐条边真实翻转后
// 重算签名”的暴力结果完全一致，覆盖含共享供电与反向边的小网络。
func TestImpactEngineMatchesBruteForce(t *testing.T) {
	net := mustNet(t, `{
      "edges":[
        {"id":"gate","from":"a","to":"b","head":{"power":"A","state":"closed"},"tail":{"power":"B","state":"closed"}},
        {"id":"open1","from":"s","to":"a","head":{"power":"A","state":"open"},"tail":{"power":"A","state":"open"}},
        {"id":"open2","from":"b","to":"t","head":{"power":"B","state":"open"},"tail":{"power":"B","state":"open"}},
        {"id":"back","from":"t","to":"s","head":{"power":"C","state":"open"},"tail":{"power":"C","state":"open"}}
      ],
      "forbidden":[["s","t"],["a","t"]]}`)

	base := LightweightSignatures(net)
	engine := NewImpactEngine(net)

	for ei := range net.Edges {
		cur := net.Edges[ei].Head.Report
		target := flipTarget(cur)
		brute := ImpactOfSingleChange(net, base, ei, cur, target)
		fast := engine.Impact(ei)

		bs := append([]string(nil), brute.AffectedPairs...)
		fs := append([]string(nil), fast.AffectedPairs...)
		sort.Strings(bs)
		sort.Strings(fs)
		if !equalStrings(bs, fs) || brute.PairCount != fast.PairCount {
			t.Fatalf("edge %s: brute affected=%v count=%d, engine affected=%v count=%d",
				net.Edges[ei].ID, bs, brute.PairCount, fs, fast.PairCount)
		}
	}
}

// TestImpactEngineSyntheticGradient 合成大图上的影响梯度：共享桥影响全部
// 交叉对，独立对角边各影响 1 对，可通行边影响 0。
func TestImpactEngineSyntheticGradient(t *testing.T) {
	const cloud = 5
	net := BuildSyntheticNetwork(cloud)
	impacts := NewImpactEngine(net).AllImpacts()
	byID := map[string]EdgeImpact{}
	for _, im := range impacts {
		byID[im.EdgeID] = im
	}

	bridge := byID["bridge"]
	if bridge.PairCount != cloud*cloud {
		t.Fatalf("bridge impact = %d, want %d cross pairs", bridge.PairCount, cloud*cloud)
	}
	// 桥默认关闸：翻转前交叉对不可达，放开后桥打通，全部变为可达。
	if bridge.BeforeReachable || !bridge.AfterReachable {
		t.Fatalf("bridge reachability transition wrong: %+v", bridge)
	}
	for i := 0; i < cloud; i++ {
		id := strconv.Itoa(i)
		d := byID["d"+id]
		if d.PairCount != 1 {
			t.Fatalf("diagonal edge d%d impact = %d, want 1", i, d.PairCount)
		}
		in := byID["in"+id]
		out := byID["out"+id]
		if in.PairCount != 0 || out.PairCount != 0 {
			t.Fatalf("carrying edge in%d/out%d must have zero impact, got %d/%d",
				i, i, in.PairCount, out.PairCount)
		}
	}
}

// TestCompletionFallbackBeyondThreshold unknown 边超过穷举阈值时，补全校验
// 必须降级为只验证最不利世界（不做 2^k 枚举），且仍与悲观割结论一致。
func TestCompletionFallbackBeyondThreshold(t *testing.T) {
	// 构造超过 exhaustiveUnknownLimit 条 unknown 边的链式网络。
	var edgeDocs strings.Builder
	for i := 0; i <= exhaustiveUnknownLimit; i++ {
		from := "n" + strconv.Itoa(i)
		to := "n" + strconv.Itoa(i+1)
		if i > 0 {
			edgeDocs.WriteByte(',')
		}
		fmt.Fprintf(&edgeDocs,
			`{"id":"u%d","from":%q,"to":%q,"head":{"power":"P","state":""},"tail":{"power":"P","state":""}}`,
			i, from, to)
	}
	doc := fmt.Sprintf(`{"edges":[%s],"forbidden":[["n0",%q]]}`,
		edgeDocs.String(), "n"+strconv.Itoa(exhaustiveUnknownLimit+1))

	net := mustNet(t, doc)
	rep := Analyze(net) // 必须快速返回，不能陷入 2^k 枚举
	if len(rep.CompletionChecks) != 1 {
		t.Fatalf("want one completion check, got %d", len(rep.CompletionChecks))
	}
	cc := rep.CompletionChecks[0]
	if cc.Exhaustive || cc.Completions != 0 {
		t.Fatalf("expected non-exhaustive fallback, got %+v", cc)
	}
	// 整条链全是 unknown（悲观可通行），最不利世界下 n0 可达末端，无法隔离；
	// 悲观割同样判不可证明，二者结论一致（MatchesCut=true）。
	if cc.AllUnreachable {
		t.Fatalf("all-unknown chain must be reachable in worst case: %+v", cc)
	}
	if !cc.MatchesCut {
		t.Fatalf("pessimistic cut and worst-case completion must agree: %+v", cc)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
