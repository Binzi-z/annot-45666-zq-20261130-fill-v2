package fixture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// GateState 是一道关闸被观察到的状态。
//
// 关闸（默认关闭/默认关闸）控制一条边的数据面是否可通行：
//   - GateClosed：关闸闭合，边被阻断，不能承载流量；
//   - GateOpen  ：关闸打开，边可通行；
//   - GateUnknown：没有可信报告，状态未知。
//
// “读到无报告只表示未知，不能当作已断开”：未知边在悲观可达性里必须
// 当作“可能通行”，只有被存活观察器明确报告为 closed 的边，才能作为
// 可断开容量进入最小断面。
type GateState int

const (
	GateUnknown GateState = iota
	GateClosed            // 关闸闭合 => 边阻断
	GateOpen              // 关闸打开 => 边可通行
)

// String 用于稳定的人类可读输出。
func (g GateState) String() string {
	switch g {
	case GateClosed:
		return "closed"
	case GateOpen:
		return "open"
	default:
		return "unknown"
	}
}

// MarshalJSON 让 GateState 在 JSON 输出里呈现为词表字符串。
func (g GateState) MarshalJSON() ([]byte, error) {
	return json.Marshal(g.String())
}

// Observer 是边的某一端部署的观察器/探针。一条边的两个端点各自记录
// 自己看到的启用状态，并且观察器挂在一个物理供电组上。
type Observer struct {
	Name       string    // 观察器标识，通常是 "<edgeID>:<from|to>"
	EdgeIndex  int       // 所观察的边
	At         string    // 所在端点（节点名）
	PowerGroup string    // 物理供电组
	Report     GateState // 该端记录的报告，GateUnknown 表示无报告
}

// Edge 是一条有向边（方向相反的边就是两条独立的 Edge）。
type Edge struct {
	ID   string
	From string
	To   string
	Head Observer // From 端观察器
	Tail Observer // To 端观察器
}

// Network 是归一化后的纯数据地图。
type Network struct {
	Edges       []Edge
	Nodes       []string // 排序去重后的全部节点
	FaultGroups []string // 排序去重后的全部物理供电组
	Forbidden   [][2]string
	nodeIndex   map[string]int
	edgeIndex   map[string]int
}

func (n *Network) NodeID(name string) int { return n.nodeIndex[name] }

func (n *Network) EdgeID(id string) int {
	if i, ok := n.edgeIndex[id]; ok {
		return i
	}
	return -1
}

// Observation 是单条局部报告的展开形式，便于矛盾检测统一处理。
type Observation struct {
	ObserverName string
	EdgeID       string
	EdgeIndex    int
	PowerGroup   string
	At           string
	State        GateState
}

// Observations 把两端观察器里“确实有报告”的项展开（无报告不产生事实）。
func (n *Network) Observations() []Observation {
	var out []Observation
	for i := range n.Edges {
		for _, o := range []Observer{n.Edges[i].Head, n.Edges[i].Tail} {
			if o.Report == GateUnknown {
				continue
			}
			out = append(out, Observation{
				ObserverName: o.Name,
				EdgeID:       n.Edges[i].ID,
				EdgeIndex:    i,
				PowerGroup:   o.PowerGroup,
				At:           o.At,
				State:        o.Report,
			})
		}
	}
	return out
}

// ---- 原始 JSON（同时支持发布夹具的紧凑格式与富格式） ----

type rawEnd struct {
	Power string `json:"power"`
	State string `json:"state"`
}

type rawEdge struct {
	ID         string    `json:"id"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	Head       *rawEnd   `json:"head"`
	Tail       *rawEnd   `json:"tail"`
	ProbePower *[]string `json:"probePower"`
	Reported   *[]string `json:"reported"`
}

type rawMap struct {
	Nodes       []string          `json:"nodes"`
	Edges       []json.RawMessage `json:"edges"`
	ProbePower  []string          `json:"probePower"`
	Reported    []string          `json:"reported"`
	Forbidden   [][2]string       `json:"forbidden"`
	FaultGroups []string          `json:"faultGroups"`
}

func parseGate(word string) (GateState, error) {
	switch word {
	case "", "unknown", "null", "none", "nil":
		return GateUnknown, nil
	case "closed", "blocked", "down", "off":
		return GateClosed, nil
	case "open", "enabled", "up", "on":
		return GateOpen, nil
	default:
		return GateUnknown, fmt.Errorf("unknown gate state %q (want closed|open|unknown)", word)
	}
}

// UnmarshalNetwork 解析地图。兼容发布夹具的数组边紧凑格式
// ["from","to"] + 顶层 probePower/reported，也支持带 head/tail 的富格式。
func UnmarshalNetwork(data []byte) (*Network, error) {
	// Windows 工具链/编辑器常会写出 UTF-8 BOM，先剥离再解码。
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var raw rawMap
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode map: %w", err)
	}

	nodeSet := map[string]struct{}{}
	for _, name := range raw.Nodes {
		nodeSet[name] = struct{}{}
	}
	groupSet := map[string]struct{}{}
	for _, g := range raw.FaultGroups {
		groupSet[g] = struct{}{}
	}

	var edges []Edge
	addNode := func(name string) { nodeSet[name] = struct{}{} }

	// slot 取第 i 条边的两端紧凑槽位。顶层数组若与边数等长，表示每边一个
	// 值、两端共用（发布夹具即如此）；若按 2*边数展开，则取 [head,tail]。
	slot := func(arr []string, i int) (head, tail string) {
		if len(arr) == len(raw.Edges) {
			return arr[i], arr[i]
		}
		pos := i * 2
		if pos+1 < len(arr) {
			return arr[pos], arr[pos+1]
		}
		if i < len(arr) {
			return arr[i], arr[i]
		}
		return "", ""
	}

	for idx, item := range raw.Edges {
		var from, to string
		var head, tail rawEnd
		probePower := raw.ProbePower
		reported := raw.Reported

		var arr [2]string
		if err := json.Unmarshal(item, &arr); err == nil {
			from, to = arr[0], arr[1]
		} else {
			var re rawEdge
			if err := json.Unmarshal(item, &re); err != nil {
				return nil, fmt.Errorf("edge %d: %w", idx, err)
			}
			from, to = re.From, re.To
			if re.Head != nil {
				head = *re.Head
			}
			if re.Tail != nil {
				tail = *re.Tail
			}
			if re.ProbePower != nil {
				probePower = *re.ProbePower
			}
			if re.Reported != nil {
				reported = *re.Reported
			}
		}
		if from == "" || to == "" {
			return nil, fmt.Errorf("edge %d needs both endpoints", idx)
		}

		// 紧凑格式：优先使用边对象自带的覆盖值，否则回退到顶层数组。
		headPower, tailPower := slot(orList(probePower, raw.ProbePower), idx)
		headWord, tailWord := slot(orList(reported, raw.Reported), idx)
		if head.Power != "" {
			headPower = head.Power
		}
		if tail.Power != "" {
			tailPower = tail.Power
		}
		if head.State != "" {
			headWord = head.State
		}
		if tail.State != "" {
			tailWord = tail.State
		}
		if headPower == "" {
			headPower = "P0"
		}
		if tailPower == "" {
			tailPower = headPower
		}
		headState, err := parseGate(headWord)
		if err != nil {
			return nil, fmt.Errorf("edge %d head: %w", idx, err)
		}
		tailState, err := parseGate(tailWord)
		if err != nil {
			return nil, fmt.Errorf("edge %d tail: %w", idx, err)
		}

		id := fmt.Sprintf("e%d", idx)
		// 富格式里若对象带 id，需要二次解码取 id（上面走的是数组分支判断）。
		var probeID struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(item, &probeID)
		if probeID.ID != "" {
			id = probeID.ID
		}

		e := Edge{
			ID:   id,
			From: from,
			To:   to,
			Head: Observer{Name: id + ":from", EdgeIndex: idx, At: from, PowerGroup: headPower, Report: headState},
			Tail: Observer{Name: id + ":to", EdgeIndex: idx, At: to, PowerGroup: tailPower, Report: tailState},
		}
		edges = append(edges, e)
		addNode(from)
		addNode(to)
		groupSet[headPower] = struct{}{}
		groupSet[tailPower] = struct{}{}
	}

	forbidden := append([][2]string(nil), raw.Forbidden...)
	if len(forbidden) == 0 {
		forbidden = defaultForbidden(edges)
	}
	for _, pair := range forbidden {
		addNode(pair[0])
		addNode(pair[1])
	}

	nodes := sortedKeys(nodeSet)
	groups := sortedKeys(groupSet)
	n := &Network{
		Edges:       edges,
		Nodes:       nodes,
		FaultGroups: groups,
		Forbidden:   forbidden,
		nodeIndex:   map[string]int{},
		edgeIndex:   map[string]int{},
	}
	for i, name := range nodes {
		n.nodeIndex[name] = i
	}
	for i, e := range edges {
		n.edgeIndex[e.ID] = i
	}
	return n, nil
}

// orList 优先返回边对象自带的覆盖数组，否则用顶层数组。
func orList(local, topLevel []string) []string {
	if local != nil {
		return local
	}
	return topLevel
}

// defaultForbidden：未显式给 forbidden 时，把“只做源不做宿”的节点到
// “只做宿不做源”的节点两两配对（夹具 p->x->q 即得 {p}->{q}）。
func defaultForbidden(edges []Edge) [][2]string {
	outDegree := map[string]int{}
	inDegree := map[string]int{}
	for _, e := range edges {
		outDegree[e.From]++
		inDegree[e.To]++
	}
	var sources, sinks []string
	all := map[string]struct{}{}
	for _, e := range edges {
		all[e.From] = struct{}{}
		all[e.To] = struct{}{}
	}
	for name := range all {
		_, in := inDegree[name]
		_, out := outDegree[name]
		if out && !in {
			sources = append(sources, name)
		}
		if in && !out {
			sinks = append(sinks, name)
		}
	}
	sort.Strings(sources)
	sort.Strings(sinks)
	var pairs [][2]string
	for _, s := range sources {
		for _, t := range sinks {
			pairs = append(pairs, [2]string{s, t})
		}
	}
	return pairs
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Case 是发布夹具外层 cases 数组里的一个命名案例。
type Case struct {
	ID    string
	Input *Network
}

// rawCaseFile 对应 fixture.json 的外层结构。
type rawCaseFile struct {
	Title    string `json:"title"`
	Exercise string `json:"exercise"`
	Cases    []struct {
		ID    string          `json:"id"`
		Input json.RawMessage `json:"input"`
	} `json:"cases"`
}

// UnmarshalCaseFile 解析发布夹具那种带 cases 数组的文件。若输入其实是单个
// 裸地图，则返回一个 ID 为 "default" 的案例，从而两种文件都能被 CLI 读取。
func UnmarshalCaseFile(data []byte) ([]Case, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	// 先尝试外层 cases 包装。
	var wrapper rawCaseFile
	if err := json.Unmarshal(data, &wrapper); err == nil && len(wrapper.Cases) > 0 {
		out := make([]Case, 0, len(wrapper.Cases))
		for _, c := range wrapper.Cases {
			net, err := UnmarshalNetwork(c.Input)
			if err != nil {
				return nil, fmt.Errorf("case %q: %w", c.ID, err)
			}
			out = append(out, Case{ID: c.ID, Input: net})
		}
		return out, nil
	}

	// 回退为单个裸地图。
	net, err := UnmarshalNetwork(data)
	if err != nil {
		return nil, err
	}
	return []Case{{ID: "default", Input: net}}, nil
}
