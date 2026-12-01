package fixture

// dinicEdge 是残量网络里的一条有向弧。
type dinicEdge struct {
	to, rev int
	cap     int
}

type dinic struct {
	n      int
	g      [][]dinicEdge
	level  []int
	it     []int
	origin map[[2]int]int // [from,to] -> 该弧在 g[from] 中的下标
}

func newDinic(n int) *dinic {
	return &dinic{
		n:      n,
		g:      make([][]dinicEdge, n),
		level:  make([]int, n),
		it:     make([]int, n),
		origin: map[[2]int]int{},
	}
}

// addEdge 加入一条有向容量弧，同时建立反向残量弧。
func (d *dinic) addEdge(from, to, cap int) {
	key := [2]int{from, to}
	if _, exists := d.origin[key]; !exists {
		d.origin[key] = len(d.g[from])
	}
	d.g[from] = append(d.g[from], dinicEdge{to: to, rev: len(d.g[to]), cap: cap})
	d.g[to] = append(d.g[to], dinicEdge{to: from, rev: len(d.g[from]) - 1, cap: 0})
}

func (d *dinic) bfs(s int) {
	for i := range d.level {
		d.level[i] = -1
	}
	d.level[s] = 0
	queue := []int{s}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, e := range d.g[v] {
			if e.cap > 0 && d.level[e.to] < 0 {
				d.level[e.to] = d.level[v] + 1
				queue = append(queue, e.to)
			}
		}
	}
}

func (d *dinic) dfs(v, t, f int) int {
	if v == t {
		return f
	}
	for ; d.it[v] < len(d.g[v]); d.it[v]++ {
		e := &d.g[v][d.it[v]]
		if e.cap > 0 && d.level[v] < d.level[e.to] {
			got := d.dfs(e.to, t, minInt(f, e.cap))
			if got > 0 {
				e.cap -= got
				d.g[e.to][e.rev].cap += got
				return got
			}
		}
	}
	return 0
}

// maxFlow 计算 s->t 最大流（等于最小割容量）。
func (d *dinic) maxFlow(s, t int) int {
	flow := 0
	inf := d.n + 1
	for {
		d.bfs(s)
		if d.level[t] < 0 {
			return flow
		}
		for i := range d.it {
			d.it[i] = 0
		}
		for {
			f := d.dfs(s, t, inf)
			if f == 0 {
				break
			}
			flow += f
			if flow >= inf {
				return flow // 已超过任何单位边割规模，等价于不可断开
			}
		}
	}
}

// reachable 返回从 s 沿正残量弧可达的节点集合（最小割的源侧）。
func (d *dinic) reachable(s int) map[int]bool {
	seen := map[int]bool{s: true}
	queue := []int{s}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, e := range d.g[v] {
			if e.cap > 0 && !seen[e.to] {
				seen[e.to] = true
				queue = append(queue, e.to)
			}
		}
	}
	return seen
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// CutResult 是一对禁断节点的最小隔离断面计算结果。
type CutResult struct {
	// Blocking 是构成最小断面的边索引集合（容量为 1、被认证为关闸阻断的边）。
	Blocking []int
	// Size 是断面规模；Size==0 表示源宿本就不可达（无需任何探针即可证明）。
	Size int
	// Separated 为 false 表示存在仅由“可通行/未知”边构成的路径，
	// 没有任何关闸断面能切断它，该安全结论在当前假设下无法证明。
	Separated bool
}

// minIsolationCut 在“已认证阻断边”集合上计算最小断面。
//
// 容量建模：
//   - 被存活观察器认证为 closed 的边 => 容量 1（可被选入断面，每条计 1）；
//   - 其余边（open 或 unknown）        => 容量 INF（不可断开）。
//
// 未知边给 INF 正是“无报告不能当作已断开”的落点：悲观地假设它可通行，
// 因而不能靠切断一条未知边来证明隔离。
func minIsolationCut(net *Network, certifiedClosed map[int]bool, src, dst int) CutResult {
	n := len(net.Nodes)
	inf := n + 1
	d := newDinic(n)
	for i, e := range net.Edges {
		u := net.NodeID(e.From)
		v := net.NodeID(e.To)
		cap := inf
		if certifiedClosed[i] {
			cap = 1
		}
		d.addEdge(u, v, cap)
	}

	flow := d.maxFlow(src, dst)
	if flow >= inf {
		return CutResult{Separated: false}
	}
	sourceSide := d.reachable(src)
	res := CutResult{Separated: true, Size: flow}
	for i, e := range net.Edges {
		u := net.NodeID(e.From)
		v := net.NodeID(e.To)
		// 最小割 = 源侧到宿侧、且认证为阻断的跨边。
		if certifiedClosed[i] && sourceSide[u] && !sourceSide[v] {
			res.Blocking = append(res.Blocking, i)
		}
	}
	return res
}
