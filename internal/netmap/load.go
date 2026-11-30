package netmap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// 富模式 JSON 结构。
type rawEdge struct {
	ID         string     `json:"id"`
	From       string     `json:"from"`
	To         string     `json:"to"`
	PowerGroup string     `json:"powerGroup"`
	Gates      []GateSide `json:"gates"`
}

type rawObserver struct {
	PowerGroup string `json:"powerGroup"`
}

type rawReport struct {
	ID       string  `json:"id"`
	Observer string  `json:"observer"`
	Gate     rawGate `json:"gate"`
	Enabled  bool    `json:"enabled"`
}

type rawGate struct {
	Edge string   `json:"edge"`
	Side GateSide `json:"side"`
}

type rawMap struct {
	Title     string                 `json:"title"`
	Segments  []string               `json:"segments"`
	Power     []string               `json:"powerGroups"`
	Edges     []rawEdge              `json:"edges"`
	Observers map[string]rawObserver `json:"observers"`
	Reports   []rawReport            `json:"reports"`
	Forbidden [][2]string            `json:"forbiddenPairs"`
}

// 发布用例的简化模式（fixture.json 里的单个 input）。
type simpleInput struct {
	Edges      [][2]string `json:"edges"`
	ProbePower []string    `json:"probePower"`
	Reported   []string    `json:"reported"`
}

type simpleFile struct {
	Title string `json:"title"`
	Cases []struct {
		ID    string      `json:"id"`
		Input simpleInput `json:"input"`
	} `json:"cases"`
	Exercise string `json:"exercise"`
}

// LoadRich 解析富模式地图并完成校验。
func LoadRich(data []byte) (*Map, error) {
	var raw rawMap
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("解析地图 JSON 失败: %w", err)
	}
	m := &Map{
		Title:     raw.Title,
		Segments:  append([]string(nil), raw.Segments...),
		Power:     append([]string(nil), raw.Power...),
		Observers: map[string]*Observer{},
		Forbidden: append([][2]string(nil), raw.Forbidden...),
	}
	segUsed := map[string]bool{}
	for _, re := range raw.Edges {
		gates := append([]GateSide(nil), re.Gates...)
		if len(gates) == 0 {
			// 默认关闸：不显式声明门控时，视为尾端、头端两个独立门。
			gates = []GateSide{SideTail, SideHead}
		}
		m.Edges = append(m.Edges, &Edge{
			ID:         re.ID,
			From:       re.From,
			To:         re.To,
			PowerGroup: re.PowerGroup,
			Gates:      gates,
		})
		segUsed[re.From] = true
		segUsed[re.To] = true
	}
	if len(m.Segments) == 0 {
		// 允许只给边的输入：网段由边端点推导，名称排序保证稳定。
		for s := range segUsed {
			m.Segments = append(m.Segments, s)
		}
	}
	for id, ro := range raw.Observers {
		m.Observers[id] = &Observer{ID: id, PowerGroup: ro.PowerGroup}
	}
	for _, rr := range raw.Reports {
		m.Reports = append(m.Reports, &Report{
			ID:       rr.ID,
			Observer: rr.Observer,
			Gate:     Gate{EdgeID: rr.Gate.Edge, Side: rr.Gate.Side},
			Enabled:  rr.Enabled,
		})
	}
	if err := m.Finalize(); err != nil {
		return nil, err
	}
	return m, nil
}

// SimpleInput 是发布用例简化输入的公开别名，供 CLI 直接反序列化。
type SimpleInput = simpleInput

// LoadSimple 把发布用例的简化输入转成内部地图。
//
// 简化模式里每条边只有一个观察器（探针）和一个报告：
// 门控位置统一记为 edge；"closed" 表示观察到停用（enabled=false）。
// 禁止网段对取链路首尾（p -> q）。
func LoadSimple(in simpleInput) (*Map, error) {
	n := len(in.Edges)
	if len(in.ProbePower) != n {
		return nil, fmt.Errorf("probePower 数量 %d 与边数量 %d 不一致", len(in.ProbePower), n)
	}
	if len(in.Reported) != n {
		return nil, fmt.Errorf("reported 数量 %d 与边数量 %d 不一致", len(in.Reported), n)
	}
	m := &Map{Observers: map[string]*Observer{}}
	segSeen := map[string]bool{}
	var source, sink string
	for i, ep := range in.Edges {
		id := fmt.Sprintf("e%d", i+1)
		m.Edges = append(m.Edges, &Edge{
			ID:         id,
			From:       ep[0],
			To:         ep[1],
			PowerGroup: in.ProbePower[i],
			Gates:      []GateSide{SideEdge},
		})
		segSeen[ep[0]] = true
		segSeen[ep[1]] = true
		if i == 0 {
			source = ep[0]
		}
		sink = ep[1]
	}
	for s := range segSeen {
		m.Segments = append(m.Segments, s)
	}
	powerSeen := map[string]bool{}
	for i, pg := range in.ProbePower {
		obID := fmt.Sprintf("probe%d", i+1)
		m.Observers[obID] = &Observer{ID: obID, PowerGroup: pg}
		if pg != "" {
			powerSeen[pg] = true
		}
		var enabled bool
		switch in.Reported[i] {
		case "closed":
			enabled = false
		case "open":
			enabled = true
		default:
			return nil, fmt.Errorf("边 %d 的 reported 值无法识别: %q", i, in.Reported[i])
		}
		m.Reports = append(m.Reports, &Report{
			ID:       fmt.Sprintf("r%d", i+1),
			Observer: obID,
			Gate:     Gate{EdgeID: fmt.Sprintf("e%d", i+1), Side: SideEdge},
			Enabled:  enabled,
		})
	}
	for pg := range powerSeen {
		m.Power = append(m.Power, pg)
	}
	if n > 0 {
		m.Forbidden = [][2]string{{source, sink}}
	}
	if err := m.Finalize(); err != nil {
		return nil, err
	}
	return m, nil
}

// LoadAny 自动识别富模式、简化单例与 fixture.json 多用例三种形态。
// 多用例文件返回的地图顺序与文件中的 cases 顺序一致。
func LoadAny(data []byte) ([]*Map, error) {
	var probe struct {
		Cases    []json.RawMessage `json:"cases"`
		Edges    []json.RawMessage `json:"edges"`
		Segments []string          `json:"segments"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("解析 JSON 失败: %w", err)
	}
	if len(probe.Cases) > 0 {
		var sf simpleFile
		if err := json.Unmarshal(data, &sf); err != nil {
			return nil, err
		}
		var out []*Map
		for _, c := range sf.Cases {
			m, err := LoadSimple(c.Input)
			if err != nil {
				return nil, fmt.Errorf("用例 %s: %w", c.ID, err)
			}
			m.Title = c.ID
			out = append(out, m)
		}
		return out, nil
	}
	// 富模式的 edges 元素是对象 {...}，简化模式的 edges 元素是数组 [from,to]。
	if len(probe.Segments) > 0 || (len(probe.Edges) > 0 && probe.Edges[0][0] == '{') {
		m, err := LoadRich(data)
		if err != nil {
			return nil, err
		}
		return []*Map{m}, nil
	}
	if len(probe.Edges) > 0 {
		var si simpleInput
		if err := json.Unmarshal(data, &si); err != nil {
			return nil, err
		}
		m, err := LoadSimple(si)
		if err != nil {
			return nil, err
		}
		return []*Map{m}, nil
	}
	return nil, errors.New("无法识别输入：既不是富模式地图，也不是简化用例")
}

// LoadFile 从磁盘读取并识别地图文件。
func LoadFile(path string) ([]*Map, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadAny(data)
}
