// Package netmap 定义合成网络的纯数据地图、局部报告以及隔离评估语义。
//
// 语义约定（与 task/PROMPT.txt 对齐）：
//   - 边为有向边；每条边有若干“门控”（富模式下为尾端/头端两个独立门，
//     兼容模式下为单个边门）。所有门默认关闭（default-closed gate）。
//   - 一个门只有在被可见的 enabled=true 报告“打开”时才可能放行；
//     读到无报告只表示“未知”，不能当作已断开，也不能当作已接通。
//   - 每条边、每个观察器都归属于一个物理电源组；电源组失联时，
//     该组承载的边全部关断，该组观察器的报告同时被隐去（不可见）。
//   - 两个仍可见的局部报告对同一门给出相反结论时构成矛盾，
//     矛盾优先于任何隔离结论。
package netmap

import (
	"errors"
	"fmt"
	"sort"
)

// GateSide 标识边上的门控位置。
type GateSide string

const (
	SideTail GateSide = "tail" // 边尾端（出端）记录的启用状态
	SideHead GateSide = "head" // 边头端（入端）记录的启用状态
	SideEdge GateSide = "edge" // 兼容模式：整条边一个门
)

// Edge 是一条有向链路，门控默认关闭。
type Edge struct {
	ID         string
	From       string
	To         string
	PowerGroup string // 空串表示不接入任何可故障电源（恒有电）
	Gates      []GateSide
}

// Gate 是某条边上某个位置的门控标识。
type Gate struct {
	EdgeID string
	Side   GateSide
}

func (g Gate) String() string { return g.EdgeID + "." + string(g.Side) }

// Observer 是局部观察器（探针），有自己的供电归属。
type Observer struct {
	ID         string
	PowerGroup string // 空串表示不接入任何可故障电源
}

// Report 是观察器对某个门控状态的局部断言。
type Report struct {
	ID       string
	Observer string
	Gate     Gate
	Enabled  bool // true=观察到已启用（开门），false=观察到已停用（保持关闸）
}

// Map 是一次离线演练的完整地图（纯数据）。
type Map struct {
	Title       string
	Segments    []string // 网段
	Power       []string // 物理故障（电源）组
	Edges       []*Edge
	Observers   map[string]*Observer
	Reports     []*Report
	Forbidden   [][2]string        // 禁止访问的网段对（有向）
	index       map[string]int     // 网段 -> 编号
	edgeIndex   map[string]int     // 边 ID -> Edges 下标
	gateReports map[Gate][]*Report // 每个门控上的全部报告（Finalize 后按 ID 排序）
}

// SegmentCount 返回网段数量。
func (m *Map) SegmentCount() int { return len(m.Segments) }

// SegmentID 返回网段编号对应的名称，越界返回空串。
func (m *Map) SegmentID(i int) string {
	if i < 0 || i >= len(m.Segments) {
		return ""
	}
	return m.Segments[i]
}

// SegmentIndex 返回网段编号，未知网段返回 -1。
func (m *Map) SegmentIndex(id string) int {
	if m.index != nil {
		if i, ok := m.index[id]; ok {
			return i
		}
		return -1
	}
	for i, s := range m.Segments {
		if s == id {
			return i
		}
	}
	return -1
}

// EdgeIndex 返回边下标，未知边返回 -1。
func (m *Map) EdgeIndex(id string) int {
	if m.edgeIndex != nil {
		if i, ok := m.edgeIndex[id]; ok {
			return i
		}
		return -1
	}
	for i, e := range m.Edges {
		if e.ID == id {
			return i
		}
	}
	return -1
}

// AllGates 按边顺序、门顺序稳定枚举地图中的全部门控。
func (m *Map) AllGates() []Gate {
	var out []Gate
	for _, e := range m.Edges {
		for _, side := range e.Gates {
			out = append(out, Gate{EdgeID: e.ID, Side: side})
		}
	}
	return out
}

// FaultGroups 返回全部“可失联”电源组（不含空串这个恒有电组），按名称排序。
func (m *Map) FaultGroups() []string {
	seen := map[string]bool{}
	for _, g := range m.Power {
		if g != "" {
			seen[g] = true
		}
	}
	out := make([]string, 0, len(seen))
	for g := range seen {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// powerKnown 校验电源组名称是否已声明（空串恒有效）。
func (m *Map) powerKnown(g string) bool {
	if g == "" {
		return true
	}
	for _, p := range m.Power {
		if p == g {
			return true
		}
	}
	return false
}

// Finalize 建立索引并做结构性校验，加载完成后必须调用一次。
func (m *Map) Finalize() error {
	if len(m.Segments) == 0 {
		return errors.New("地图没有任何网段")
	}
	m.index = make(map[string]int, len(m.Segments))
	for i, s := range m.Segments {
		if s == "" {
			return fmt.Errorf("第 %d 个网段名称为空", i)
		}
		if _, dup := m.index[s]; dup {
			return fmt.Errorf("网段名称重复: %s", s)
		}
		m.index[s] = i
	}
	m.edgeIndex = make(map[string]int, len(m.Edges))
	if len(m.Edges) == 0 {
		return errors.New("地图没有任何边")
	}
	for i, e := range m.Edges {
		if e.ID == "" {
			return fmt.Errorf("第 %d 条边没有 ID", i)
		}
		if _, dup := m.edgeIndex[e.ID]; dup {
			return fmt.Errorf("边 ID 重复: %s", e.ID)
		}
		if m.SegmentIndex(e.From) < 0 {
			return fmt.Errorf("边 %s 的起点网段未知: %s", e.ID, e.From)
		}
		if m.SegmentIndex(e.To) < 0 {
			return fmt.Errorf("边 %s 的终点网段未知: %s", e.ID, e.To)
		}
		if !m.powerKnown(e.PowerGroup) {
			return fmt.Errorf("边 %s 引用了未声明的电源组: %q", e.ID, e.PowerGroup)
		}
		if len(e.Gates) == 0 {
			return fmt.Errorf("边 %s 没有任何门控（默认关闸，至少需要一个门）", e.ID)
		}
		seen := map[GateSide]bool{}
		for _, side := range e.Gates {
			if side != SideTail && side != SideHead && side != SideEdge {
				return fmt.Errorf("边 %s 出现未知门控位置: %q", e.ID, side)
			}
			if seen[side] {
				return fmt.Errorf("边 %s 的门控位置重复: %q", e.ID, side)
			}
			seen[side] = true
		}
		m.edgeIndex[e.ID] = i
	}
	if m.Observers == nil {
		m.Observers = map[string]*Observer{}
	}
	for id, ob := range m.Observers {
		if ob.ID == "" {
			ob.ID = id
		}
		if ob.ID != id {
			return fmt.Errorf("观察器键名 %q 与 ID %q 不一致", id, ob.ID)
		}
		if !m.powerKnown(ob.PowerGroup) {
			return fmt.Errorf("观察器 %s 引用了未声明的电源组: %q", id, ob.PowerGroup)
		}
	}
	gateKnown := map[Gate]bool{}
	for _, g := range m.AllGates() {
		gateKnown[g] = true
	}
	reportSeen := map[string]bool{}
	for i, r := range m.Reports {
		if r.ID == "" {
			return fmt.Errorf("第 %d 条报告没有 ID", i)
		}
		if reportSeen[r.ID] {
			return fmt.Errorf("报告 ID 重复: %s", r.ID)
		}
		reportSeen[r.ID] = true
		if _, ok := m.Observers[r.Observer]; !ok {
			return fmt.Errorf("报告 %s 引用了未知观察器: %s", r.ID, r.Observer)
		}
		if !gateKnown[r.Gate] {
			return fmt.Errorf("报告 %s 引用了未知门控: %s", r.ID, r.Gate)
		}
	}
	for i, pair := range m.Forbidden {
		if m.SegmentIndex(pair[0]) < 0 {
			return fmt.Errorf("第 %d 对禁止网段的源网段未知: %s", i, pair[0])
		}
		if m.SegmentIndex(pair[1]) < 0 {
			return fmt.Errorf("第 %d 对禁止网段的目的网段未知: %s", i, pair[1])
		}
		if pair[0] == pair[1] {
			return fmt.Errorf("第 %d 对禁止网段的两端相同: %s", i, pair[0])
		}
	}
	m.gateReports = make(map[Gate][]*Report, len(m.AllGates()))
	for _, r := range m.Reports {
		m.gateReports[r.Gate] = append(m.gateReports[r.Gate], r)
	}
	for g := range m.gateReports {
		rs := m.gateReports[g]
		sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	}
	return nil
}
