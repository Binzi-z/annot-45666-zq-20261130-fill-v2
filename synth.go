package fixture

import (
	"encoding/json"
	"fmt"
	"sort"
)

// BuildSyntheticNetwork 生成确定性的合成网络（不使用随机源，保证离线演练
// 可复现）。它专门服务于“单条状态变化影响多少个禁断网段对”的测量：
//
//	cloud 个源 S_i；两类宿——对角宿 U_i 与交叉宿 T_j。
//	每个源经可通行汇聚边到 A，A 经唯一“瓶颈桥” A->B（默认关闸）到 B，
//	B 经可通行分发边到各 T_j；另有独立关闸边 d_i: S_i->U_i（到 U_i 的唯一
//	路径）。
//
// 关键设计：
//   - 瓶颈桥两端观察器分属不同供电组 PG_A/PG_B，任一单组失联都仍有关闸
//     证据存活，故交叉对 S_i->T_j 对单故障鲁棒。
//   - d_i 仅由单一供电组 PGD_i 观察，故对角对 S_i->U_i 不鲁棒，演示
//     “单点供电即单点失效”。
//   - 翻转瓶颈桥一次影响全部 cloud^2 个交叉对；翻转 d_i 只影响 1 个对角对；
//     翻转可通行的汇聚/分发边不改变任何结论，形成 cloud^2 / 1 / 0 的梯度。
func BuildSyntheticNetwork(cloud int) *Network {
	if cloud < 1 {
		panic(fmt.Sprintf("bad synthetic cloud=%d", cloud))
	}
	data := buildSyntheticJSON(cloud)
	net, err := UnmarshalNetwork(data)
	if err != nil {
		panic(err) // 内部构造的输入应当始终合法
	}
	return net
}

func buildSyntheticJSON(cloud int) []byte {
	type end struct {
		Power string `json:"power"`
		State string `json:"state"`
	}
	type edge struct {
		ID   string `json:"id"`
		From string `json:"from"`
		To   string `json:"to"`
		Head end    `json:"head"`
		Tail end    `json:"tail"`
	}
	type doc struct {
		Nodes     []string    `json:"nodes"`
		Edges     []edge      `json:"edges"`
		Forbidden [][2]string `json:"forbidden"`
	}

	nodes := []string{"A", "B"}
	for i := 0; i < cloud; i++ {
		// U_i：对角宿，仅经独立关闸边 d_i 到达；T_i：交叉宿，经共享桥到达。
		nodes = append(nodes, fmt.Sprintf("S%d", i), fmt.Sprintf("U%d", i), fmt.Sprintf("T%d", i))
	}

	var edges []edge
	// 汇聚边 S_i -> A：可通行，观察器挂在按 i 轮换的供电组上。
	for i := 0; i < cloud; i++ {
		pg := fmt.Sprintf("PGS%d", i%maxPowerGroups)
		edges = append(edges, edge{
			ID: fmt.Sprintf("in%d", i), From: fmt.Sprintf("S%d", i), To: "A",
			Head: end{Power: pg, State: "open"}, Tail: end{Power: pg, State: "open"},
		})
	}
	// 瓶颈桥 A -> B：默认关闸，两端观察器分属不同供电组（单故障鲁棒）。
	edges = append(edges, edge{
		ID: "bridge", From: "A", To: "B",
		Head: end{Power: "PG_A", State: "closed"},
		Tail: end{Power: "PG_B", State: "closed"},
	})
	// 分发边 B -> T_j：可通行。
	for j := 0; j < cloud; j++ {
		pg := fmt.Sprintf("PGT%d", j%maxPowerGroups)
		edges = append(edges, edge{
			ID: fmt.Sprintf("out%d", j), From: "B", To: fmt.Sprintf("T%d", j),
			Head: end{Power: pg, State: "open"}, Tail: end{Power: pg, State: "open"},
		})
	}
	// 对角直连关闸边 d_i: S_i -> U_i，是到达 U_i 的唯一路径（默认关闸）。
	// 翻转 d_i 只影响对角对 (S_i,U_i) 这一对；其探针单一供电，故该对不鲁棒。
	for i := 0; i < cloud; i++ {
		pg := fmt.Sprintf("PGD%d", i)
		edges = append(edges, edge{
			ID: fmt.Sprintf("d%d", i), From: fmt.Sprintf("S%d", i), To: fmt.Sprintf("U%d", i),
			Head: end{Power: pg, State: "closed"}, Tail: end{Power: pg, State: "closed"},
		})
	}

	var forbidden [][2]string
	for i := 0; i < cloud; i++ {
		// 对角对：唯一阻断依赖 d_i（单点供电，演示不鲁棒依赖）。
		forbidden = append(forbidden, [2]string{fmt.Sprintf("S%d", i), fmt.Sprintf("U%d", i)})
		// 交叉对：全部经共享桥，翻转桥一次影响 cloud^2 对。
		for j := 0; j < cloud; j++ {
			forbidden = append(forbidden, [2]string{fmt.Sprintf("S%d", i), fmt.Sprintf("T%d", j)})
		}
	}

	d := doc{Nodes: nodes, Edges: edges, Forbidden: forbidden}
	out, err := json.Marshal(d)
	if err != nil {
		panic(err)
	}
	return out
}

const maxPowerGroups = 3

// EdgeImpact 是单条边状态翻转对禁断网段对证明的影响。
type EdgeImpact struct {
	EdgeID      string    `json:"edgeId"`
	From        string    `json:"from"`
	To          string    `json:"to"`
	ChangedFrom GateState `json:"changedFrom"`
	ChangedTo   GateState `json:"changedTo"`
	// AffectedPairs 是状态翻转后结论（可达性/可证明性/鲁棒性）发生变化的
	// 禁断对，格式 "src->dst"。
	AffectedPairs []string `json:"affectedPairs"`
	PairCount     int      `json:"pairCount"`
	// BeforeReachable / AfterReachable 记录首个受影响对的悲观可达性变化。
	BeforeReachable bool `json:"beforeReachable"`
	AfterReachable  bool `json:"afterReachable"`
}

// PairSig 是影响分析所需的轻量结论签名，只保留会随单条状态变化而改变的
// 三个判定，避免为每条边重算探针集与补全穷举。
type PairSig struct {
	Source     string `json:"source"`
	Target     string `json:"target"`
	Reachable  bool   `json:"reachable"`  // 无故障基线下的悲观可达性
	Robust     bool   `json:"robust"`     // 每个单故障场景都能证明不可达
	Suppressed bool   `json:"suppressed"` // 触及矛盾报告
}

// scenarioAdj 缓存一个故障场景下的悲观邻接表：认证阻断边被移除，
// 其余边（含 unknown）保留。整个签名计算只需为每个故障组构建一次，
// 避免在每条边、每对节点的 BFS 里反复分配邻接表。
func scenarioAdj(net *Network, fault string) [][]int {
	blocked := certifiedClosed(net, fault)
	adj := make([][]int, len(net.Nodes))
	for i, e := range net.Edges {
		if blocked[i] {
			continue
		}
		adj[net.NodeID(e.From)] = append(adj[net.NodeID(e.From)], net.NodeID(e.To))
	}
	return adj
}

func reachOn(adj [][]int, src, dst int) bool {
	seen := make([]bool, len(adj))
	seen[src] = true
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

// LightweightSignatures 计算全部禁断对的结论签名。每个故障场景只构建一次
// 邻接表，随后各对仅做一次 BFS，适合被单条状态变化反复调用。
func LightweightSignatures(net *Network) []PairSig {
	contradicted := ContradictedEdges(FindContradictions(net), net)
	groups := append([]string{""}, net.FaultGroups...)
	adjs := make([][][]int, len(groups))
	for gi, fault := range groups {
		adjs[gi] = scenarioAdj(net, fault)
	}

	out := make([]PairSig, 0, len(net.Forbidden))
	for _, pair := range net.Forbidden {
		src := net.NodeID(pair[0])
		dst := net.NodeID(pair[1])
		sig := PairSig{Source: pair[0], Target: pair[1]}
		sig.Suppressed = pairTouchesContradiction(net, contradicted, src, dst)
		if sig.Suppressed {
			out = append(out, sig)
			continue
		}
		sig.Robust = true
		for gi := range groups {
			reachable := reachOn(adjs[gi], src, dst)
			if gi == 0 {
				sig.Reachable = reachable // groups[0] == "" 无故障基线
			}
			if reachable {
				sig.Robust = false
			}
		}
		out = append(out, sig)
	}
	return out
}

// ImpactOfSingleChange 是“暴力重算”版本：真实翻转一条边后重算全部签名，
// 与 base 比较。小图测试用它与快速引擎 ImpactEngine 交叉校验。
func ImpactOfSingleChange(net *Network, base []PairSig, edgeIdx int, from, to GateState) EdgeImpact {
	e := net.Edges[edgeIdx]

	mutated := cloneNetwork(net)
	setEdgeState(mutated, edgeIdx, to)
	after := LightweightSignatures(mutated)

	imp := EdgeImpact{
		EdgeID:      e.ID,
		From:        e.From,
		To:          e.To,
		ChangedFrom: from,
		ChangedTo:   to,
	}
	imp.AffectedPairs, imp.PairCount = diffSignatures(base, after)
	if imp.PairCount > 0 {
		key := imp.AffectedPairs[0]
		imp.BeforeReachable = sigReachable(base, key)
		imp.AfterReachable = sigReachable(after, key)
	}
	return imp
}

func sigReachable(sigs []PairSig, pairKey string) bool {
	for _, s := range sigs {
		if s.Source+"->"+s.Target == pairKey {
			return s.Reachable
		}
	}
	return false
}

func diffSignatures(before, after []PairSig) ([]string, int) {
	key := func(s PairSig) string { return s.Source + "->" + s.Target }
	afterMap := map[string]PairSig{}
	for _, s := range after {
		afterMap[key(s)] = s
	}
	var changed []string
	for _, b := range before {
		a, ok := afterMap[key(b)]
		if !ok || b != a {
			changed = append(changed, key(b))
		}
	}
	return changed, len(changed)
}

// flipTarget 给出一条边的单次翻转目标状态：可通行边收紧为关闸，其余
// （关闸/未知）放开为可通行。
func flipTarget(cur GateState) GateState {
	if cur == GateOpen {
		return GateClosed
	}
	return GateOpen
}

// ImpactEngine 用预计算的每场景前向/反向可达集，把“单条状态变化影响的
// 网段对数”从 边×对×场景 的 BFS 暴力降为可达集查询（关闸->开放）外加
// 少量按源分组的移除 BFS（开放->关闸）。
type ImpactEngine struct {
	net    *Network
	n      int
	groups []string
	adjs   [][][]int // 每场景悲观邻接表
	block  []map[int]bool
	fwd    [][][]bool // fwd[gi][node][x]：场景 gi 下 node 能否到 x
	pairs  []forbidPair
}

type forbidPair struct {
	src, dst int
	key      string
}

// NewImpactEngine 预计算全部故障场景的邻接表与全节点可达位集。
func NewImpactEngine(net *Network) *ImpactEngine {
	groups := append([]string{""}, net.FaultGroups...)
	n := len(net.Nodes)
	en := &ImpactEngine{
		net: net, n: n, groups: groups,
		adjs:  make([][][]int, len(groups)),
		block: make([]map[int]bool, len(groups)),
		fwd:   make([][][]bool, len(groups)),
		pairs: make([]forbidPair, 0, len(net.Forbidden)),
	}
	for _, p := range net.Forbidden {
		en.pairs = append(en.pairs, forbidPair{
			src: net.NodeID(p[0]), dst: net.NodeID(p[1]), key: p[0] + "->" + p[1],
		})
	}
	for gi, fault := range groups {
		en.block[gi] = certifiedClosed(net, fault)
		en.adjs[gi] = en.scenarioGraph(fault)
		en.fwd[gi] = allReachBitsets(en.adjs[gi], n)
	}
	return en
}

func (en *ImpactEngine) scenarioGraph(fault string) [][]int {
	blocked := certifiedClosed(en.net, fault)
	adj := make([][]int, en.n)
	for i, e := range en.net.Edges {
		if blocked[i] {
			continue
		}
		u := en.net.NodeID(e.From)
		v := en.net.NodeID(e.To)
		adj[u] = append(adj[u], v)
	}
	return adj
}

// allReachBitsets 对每个节点跑一次 BFS，返回 [node] -> 可达位集。
func allReachBitsets(adj [][]int, n int) [][]bool {
	out := make([][]bool, n)
	for start := 0; start < n; start++ {
		bits := make([]bool, n)
		bits[start] = true
		queue := []int{start}
		for len(queue) > 0 {
			v := queue[0]
			queue = queue[1:]
			for _, w := range adj[v] {
				if !bits[w] {
					bits[w] = true
					queue = append(queue, w)
				}
			}
		}
		out[start] = bits
	}
	return out
}

// AllImpacts 计算每条边单次翻转的影响，结论与暴力重算一致但复用可达集。
func (en *ImpactEngine) AllImpacts() []EdgeImpact {
	out := make([]EdgeImpact, 0, len(en.net.Edges))
	for ei := range en.net.Edges {
		out = append(out, en.Impact(ei))
	}
	return out
}

// Impact 计算指定边翻转后受影响的禁断对集合。
func (en *ImpactEngine) Impact(edgeIdx int) EdgeImpact {
	e := en.net.Edges[edgeIdx]
	u := en.net.NodeID(e.From)
	v := en.net.NodeID(e.To)
	cur := e.Head.Report
	target := flipTarget(cur)

	affected := map[string]bool{}
	if target == GateOpen {
		// 关闸/未知 -> 开放：只在“该边原本被认证阻断”的场景里可能新增路径。
		// 新增 s->t 路径当且仅当 s 能到 u、v 能到 t、且 s 原本到不了 t。
		for gi := range en.groups {
			if !en.block[gi][edgeIdx] {
				continue // 该场景下本就未阻断，翻转无变化
			}
			for _, p := range en.pairs {
				if en.fwd[gi][p.src][u] && en.fwd[gi][v][p.dst] && !en.fwd[gi][p.src][p.dst] {
					affected[p.key] = true
				}
			}
		}
	} else {
		// 开放 -> 关闸：在“翻转后该边会被认证阻断”的场景里移除它，
		// 仅对原本经过它的对，按源分组做移除 BFS 判断是否失去可达。
		for gi := range en.groups {
			if !en.becomesBlocked(edgeIdx, en.groups[gi]) {
				continue
			}
			// 收集该场景下边 e 的“使用源”，每个源只做一次移除 BFS。
			using := map[int]bool{}
			for _, p := range en.pairs {
				if en.fwd[gi][p.src][p.dst] && en.fwd[gi][p.src][u] && en.fwd[gi][v][p.dst] {
					using[p.src] = true
				}
			}
			for src := range using {
				reach := en.reachWithout(gi, edgeIdx, src)
				for _, p := range en.pairs {
					if p.src == src && en.fwd[gi][src][p.dst] && !reach[p.dst] {
						affected[p.key] = true
					}
				}
			}
		}
	}

	keys := make([]string, 0, len(affected))
	for k := range affected {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	imp := EdgeImpact{
		EdgeID: e.ID, From: e.From, To: e.To,
		ChangedFrom: cur, ChangedTo: target,
		AffectedPairs: keys, PairCount: len(keys),
	}
	if len(keys) > 0 {
		// 基线场景为 groups[0]==""，用它给出首个受影响对的可达性变化。
		src, dst := en.pairSrc(keys[0]), en.pairDst(keys[0])
		imp.BeforeReachable = en.fwd[0][src][dst]
		if target == GateOpen {
			imp.AfterReachable = true // 开放阻断边只会新增可达
		} else {
			imp.AfterReachable = false // 收紧可通行边只会移除可达
		}
	}
	return imp
}

// becomesBlocked 判断开放边翻成关闸后，在故障 fault 下是否真的被认证阻断：
// 至少一个观察器在线。两端观察器都随故障失联时，关闸报告被隐去，边仍在。
func (en *ImpactEngine) becomesBlocked(edgeIdx int, fault string) bool {
	e := en.net.Edges[edgeIdx]
	return e.Head.PowerGroup != fault || e.Tail.PowerGroup != fault
}

// reachWithout 在场景 gi 的图上移除边 edgeIdx 后，从 src 出发的可达位集。
func (en *ImpactEngine) reachWithout(gi, edgeIdx, src int) []bool {
	adj := en.adjs[gi]
	removed := en.net.Edges[edgeIdx]
	ru := en.net.NodeID(removed.From)
	rv := en.net.NodeID(removed.To)
	bits := make([]bool, en.n)
	bits[src] = true
	queue := []int{src}
	for len(queue) > 0 {
		x := queue[0]
		queue = queue[1:]
		for _, y := range adj[x] {
			if x == ru && y == rv {
				continue // 跳过被移除的边
			}
			if !bits[y] {
				bits[y] = true
				queue = append(queue, y)
			}
		}
	}
	return bits
}

func (en *ImpactEngine) pairSrc(key string) int {
	for _, p := range en.pairs {
		if p.key == key {
			return p.src
		}
	}
	return -1
}

func (en *ImpactEngine) pairDst(key string) int {
	for _, p := range en.pairs {
		if p.key == key {
			return p.dst
		}
	}
	return -1
}

// AllSingleChangeImpacts 对每条边做一次状态翻转并汇总影响（快速引擎）。
func AllSingleChangeImpacts(net *Network) []EdgeImpact {
	return NewImpactEngine(net).AllImpacts()
}

func cloneNetwork(net *Network) *Network {
	cp := *net
	cp.Edges = append([]Edge(nil), net.Edges...) // Observer 为值类型，切片复制即独立副本
	cp.nodeIndex = net.nodeIndex
	cp.edgeIndex = net.edgeIndex
	return &cp
}

func setEdgeState(net *Network, edgeIdx int, s GateState) {
	net.Edges[edgeIdx].Head.Report = s
	net.Edges[edgeIdx].Tail.Report = s
}
