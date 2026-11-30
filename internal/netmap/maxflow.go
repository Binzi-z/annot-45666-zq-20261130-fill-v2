package netmap

// dinicEdge 是残量网络中的一条弧（正向弧与反向弧成对出现）。
type dinicEdge struct {
	to, rev int
	cap     int
}

type dinic struct {
	n     int
	graph [][]dinicEdge
	level []int
	iter  []int
}

func newDinic(n int) *dinic {
	return &dinic{n: n, graph: make([][]dinicEdge, n), level: make([]int, n), iter: make([]int, n)}
}

// addEdge 添加一条有向容量弧及其零容量反向弧。
func (d *dinic) addEdge(from, to, cap int) {
	d.graph[from] = append(d.graph[from], dinicEdge{to: to, rev: len(d.graph[to]), cap: cap})
	d.graph[to] = append(d.graph[to], dinicEdge{to: from, rev: len(d.graph[from]) - 1, cap: 0})
}

func (d *dinic) bfs(s, t int) bool {
	for i := range d.level {
		d.level[i] = -1
	}
	d.level[s] = 0
	queue := []int{s}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, e := range d.graph[v] {
			if e.cap > 0 && d.level[e.to] < 0 {
				d.level[e.to] = d.level[v] + 1
				queue = append(queue, e.to)
			}
		}
	}
	return d.level[t] >= 0
}

func (d *dinic) dfs(v, t, pushed int) int {
	if v == t {
		return pushed
	}
	for ; d.iter[v] < len(d.graph[v]); d.iter[v]++ {
		e := &d.graph[v][d.iter[v]]
		if e.cap > 0 && d.level[v] < d.level[e.to] {
			got := d.dfs(e.to, t, min(pushed, e.cap))
			if got > 0 {
				e.cap -= got
				d.graph[e.to][e.rev].cap += got
				return got
			}
		}
	}
	return 0
}

// maxFlow 计算 s->t 最大流（节点入边按添加顺序遍历，结果确定）。
func (d *dinic) maxFlow(s, t int) int {
	flow := 0
	const inf = 1 << 30
	for d.bfs(s, t) {
		for i := range d.iter {
			d.iter[i] = 0
		}
		for {
			got := d.dfs(s, t, inf)
			if got == 0 {
				break
			}
			flow += got
		}
	}
	return flow
}

// reachableInResidual 返回最大流结束后从 s 沿正残量可达的节点集合（割的 S 侧）。
func (d *dinic) reachableInResidual(s int) []bool {
	seen := make([]bool, d.n)
	seen[s] = true
	queue := []int{s}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, e := range d.graph[v] {
			if e.cap > 0 && !seen[e.to] {
				seen[e.to] = true
				queue = append(queue, e.to)
			}
		}
	}
	return seen
}

// flowArc 记录某条容量弧对应哪条地图边，便于回收割边。
type flowArc struct {
	edgeIdx int
	from    int
	arcIdx  int
}
