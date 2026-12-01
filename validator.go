package fixture

import (
	"sort"
)

// 穷举规模阈值：观察器/未知边数量不超过该值时，启用参考性的全量穷举
// （单故障、补全状态、探针子集），与割算法结果交叉校验。
const (
	exhaustiveObserverLimit = 18
	exhaustiveUnknownLimit  = 18
)

// SurvivingProbe 是某故障场景下仍在线、且其报告被断面依赖的探针。
type SurvivingProbe struct {
	Name       string    `json:"name"`
	EdgeID     string    `json:"edgeId"`
	PowerGroup string    `json:"powerGroup"`
	At         string    `json:"at"`
	Report     GateState `json:"report"`
}

// CutEvidence 是一个故障场景下的替代证据：最小断面 + 断面依赖的存活探针。
type CutEvidence struct {
	CutEdgeIDs []string         `json:"cutEdgeIds"`
	Size       int              `json:"size"`
	Probes     []SurvivingProbe `json:"probes"`
	Provable   bool             `json:"provable"`
	Reason     string           `json:"reason"`
}

// ScenarioResult 是单个故障假设（无故障或某供电组失联）下的结论。
type ScenarioResult struct {
	FaultGroup   string      `json:"faultGroup"` // "" 表示无故障基线
	HiddenProbes []string    `json:"hiddenProbes"`
	Evidence     CutEvidence `json:"evidence"`
}

// PairResult 是一对禁断网段在全部单故障假设下的隔离证明。
type PairResult struct {
	Source string `json:"source"`
	Target string `json:"target"`
	// Baseline 是无故障时的悲观可达判定（unknown 视为可通行）。
	BaselineReachable bool `json:"baselineReachable"`
	// Robust 为 true 当且仅当每个单故障场景下都能证明不可达。
	Robust bool `json:"robust"`
	// MinRobustProbes 是覆盖全部单故障场景所需的最少探针（名字集合）。
	MinRobustProbes []string `json:"minRobustProbes"`
	// RobustProbeCut 是上述探针在各场景里实际依赖的断面边集合（去重）。
	RobustProbeCut []string         `json:"robustProbeCut"`
	Scenarios      []ScenarioResult `json:"scenarios"`
	// SuppressedByContradiction 标记该对涉及的边存在互斥报告，
	// 此时不给隔离结论（矛盾优先）。
	SuppressedByContradiction bool `json:"suppressedByContradiction"`
}

// ContradictionSummary 是面向输出的矛盾条目。
type ContradictionSummary = Contradiction

// Report 是验证器的完整结论。
type Report struct {
	HasContradiction bool                   `json:"hasContradiction"`
	Contradictions   []ContradictionSummary `json:"contradictions"`
	Pairs            []PairResult           `json:"pairs"`
	FaultGroups      []string               `json:"faultGroups"`
	// CompletionChecks 记录小图补全穷举与割算法是否一致（参考校验）。
	CompletionChecks []CompletionCheck `json:"completionChecks"`
	// Exhaustive 标注本次结论是否经过全量穷举交叉校验。
	Exhaustive bool `json:"exhaustive"`
}

// CompletionCheck 记录一对禁断节点的补全穷举校验结果。
type CompletionCheck struct {
	Source       string   `json:"source"`
	Target       string   `json:"target"`
	UnknownEdges []string `json:"unknownEdges"`
	// Completions 为实际枚举的补全数；非穷举（unknown 边超阈值）时为 0。
	Completions int `json:"completions"`
	// Exhaustive 表示是否枚举了全部 2^k 个补全；false 表示只验证最不利世界。
	Exhaustive     bool `json:"exhaustive"`
	AllUnreachable bool `json:"allUnreachable"`
	MatchesCut     bool `json:"matchesCut"`
}

// Analyze 是验证器入口：先查矛盾（矛盾优先），再逐对、逐单故障场景
// 计算最小隔离断面与替代证据，并求鲁棒的最少探针集。
func Analyze(net *Network) *Report {
	rep := &Report{FaultGroups: append([]string(nil), net.FaultGroups...)}

	contradictions := FindContradictions(net)
	rep.HasContradiction = len(contradictions) > 0
	rep.Contradictions = append(rep.Contradictions, contradictions...)
	contradicted := ContradictedEdges(contradictions, net)

	small := len(net.Observations()) <= exhaustiveObserverLimit
	rep.Exhaustive = small

	// 场景列表：无故障基线 + 每个物理供电组单独失联。
	scenarioGroups := append([]string{""}, net.FaultGroups...)

	for _, pair := range net.Forbidden {
		pr := PairResult{Source: pair[0], Target: pair[1]}
		src := net.NodeID(pair[0])
		dst := net.NodeID(pair[1])

		// 该对是否触及矛盾边（矛盾边出现在某条 src->dst 路径上）。
		pr.SuppressedByContradiction = pairTouchesContradiction(net, contradicted, src, dst)

		for _, fault := range scenarioGroups {
			hidden := hiddenProbes(net, fault)
			certified := certifiedClosed(net, fault)
			baseline := pessimisticReachable(net, certified, src, dst)
			if fault == "" {
				pr.BaselineReachable = baseline
			}

			sr := ScenarioResult{FaultGroup: fault, HiddenProbes: hidden}
			if pr.SuppressedByContradiction {
				sr.Evidence = CutEvidence{Provable: false,
					Reason: "withheld: edge reports on relevant path are contradictory"}
				pr.Scenarios = append(pr.Scenarios, sr)
				continue
			}

			cut := minIsolationCut(net, certified, src, dst)
			sr.Evidence = buildEvidence(net, cut, certified, fault)
			pr.Scenarios = append(pr.Scenarios, sr)
		}

		pr.Robust = allFaultScenariosProvable(pr.Scenarios)
		if pr.Robust && !pr.SuppressedByContradiction {
			pr.MinRobustProbes, pr.RobustProbeCut = minRobustProbeSet(net, pr, contradicted, src, dst, small)
		}

		// 矛盾优先：被抑制的对不参与补全穷举（其结论已被矛盾取代）。
		// completionCrossCheck 内部对 unknown 边数自带阈值，不会指数爆炸。
		if !pr.SuppressedByContradiction {
			rep.CompletionChecks = append(rep.CompletionChecks,
				completionCrossCheck(net, pr, src, dst))
		}

		rep.Pairs = append(rep.Pairs, pr)
	}
	return rep
}

// certifiedClosed 返回在故障 fault（""=无故障）下，仍被在线观察器明确
// 报告为 closed 的边集合。供电组 fault 的观察器全部失联，其报告被隐去；
// 只要任一端有在线的 closed 报告，该边即被认证为阻断。
func certifiedClosed(net *Network, fault string) map[int]bool {
	m := map[int]bool{}
	for i, e := range net.Edges {
		headOK := e.Head.Report == GateClosed && e.Head.PowerGroup != fault
		tailOK := e.Tail.Report == GateClosed && e.Tail.PowerGroup != fault
		if headOK || tailOK {
			m[i] = true
		}
	}
	return m
}

func hiddenProbes(net *Network, fault string) []string {
	if fault == "" {
		return nil
	}
	var hidden []string
	for _, e := range net.Edges {
		if e.Head.PowerGroup == fault {
			hidden = append(hidden, e.Head.Name)
		}
		if e.Tail.PowerGroup == fault {
			hidden = append(hidden, e.Tail.Name)
		}
	}
	sort.Strings(hidden)
	return hidden
}

// pessimisticReachable 在悲观假设下判断 src->dst：只有认证阻断边被移除，
// 其余边（含 unknown）一律保留。返回 true 表示存在可能的可用路径。
func pessimisticReachable(net *Network, blocked map[int]bool, src, dst int) bool {
	adj := make([][]int, len(net.Nodes))
	for i, e := range net.Edges {
		if blocked[i] {
			continue
		}
		adj[net.NodeID(e.From)] = append(adj[net.NodeID(e.From)], net.NodeID(e.To))
	}
	seen := make([]bool, len(net.Nodes))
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

func buildEvidence(net *Network, cut CutResult, certified map[int]bool, fault string) CutEvidence {
	ev := CutEvidence{Provable: cut.Separated, Size: cut.Size}
	if !cut.Separated {
		ev.Reason = "no isolating cut: a path uses only open/unknown (possibly carrying) edges"
		return ev
	}
	for _, ei := range cut.Blocking {
		ev.CutEdgeIDs = append(ev.CutEdgeIDs, net.Edges[ei].ID)
		for _, o := range []Observer{net.Edges[ei].Head, net.Edges[ei].Tail} {
			if o.Report == GateClosed && o.PowerGroup != fault {
				ev.Probes = append(ev.Probes, SurvivingProbe{
					Name: o.Name, EdgeID: net.Edges[ei].ID,
					PowerGroup: o.PowerGroup, At: o.At, Report: o.Report,
				})
			}
		}
	}
	sort.Strings(ev.CutEdgeIDs)
	sort.Slice(ev.Probes, func(i, j int) bool { return ev.Probes[i].Name < ev.Probes[j].Name })
	if len(ev.CutEdgeIDs) == 0 {
		ev.Reason = "already unreachable; no probe needed"
	} else {
		ev.Reason = "separation witnessed by surviving closed-gate probes"
	}
	return ev
}

func allFaultScenariosProvable(scenarios []ScenarioResult) bool {
	for _, s := range scenarios {
		if !s.Evidence.Provable {
			return false
		}
	}
	return true
}

// pairTouchesContradiction 判断矛盾边是否出现在 src->dst 的某条路径上。
// 用“在所有边都可通行”的图上做可达，再判断矛盾边是否为可达边，
// 简化为：矛盾边的 From 可达自 src，且其 To 可达 dst。
func pairTouchesContradiction(net *Network, contr map[int]bool, src, dst int) bool {
	if len(contr) == 0 {
		return false
	}
	canReachFrom := reachableSet(net, src, false)
	canReachDst := reachableSet(net, dst, true)
	for ei := range contr {
		e := net.Edges[ei]
		if canReachFrom[net.NodeID(e.From)] && canReachDst[net.NodeID(e.To)] {
			return true
		}
	}
	return false
}

// reachableSet 返回从 start 出发的可达集合；reverse=true 时在反向图上计算
// （即“能到达 start”的节点集合）。
func reachableSet(net *Network, start int, reverse bool) map[int]bool {
	adj := make([][]int, len(net.Nodes))
	for _, e := range net.Edges {
		u := net.NodeID(e.From)
		v := net.NodeID(e.To)
		if reverse {
			adj[v] = append(adj[v], u)
		} else {
			adj[u] = append(adj[u], v)
		}
	}
	seen := map[int]bool{start: true}
	queue := []int{start}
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
	return seen
}
