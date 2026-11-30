// Package gen 用固定种子确定性地生成用于性能与敏感性测试的大型合成网络。
package gen

import (
	"fmt"
	"math/rand"

	"example.com/defensive/task45666/internal/netmap"
)

// Params 控制大图规模。零值字段会在 Generate 内替换为默认值。
type Params struct {
	Segments       int // 网段数
	EdgeFactor     int // 每网段平均出边数
	PowerGroups    int // 物理电源（故障）组数
	ForbiddenPairs int // 抽取的禁止网段对数
	Seed           int64
}

// Generate 构造一张随机但确定性的富模式地图。
//
// 布局要点（均为刻意设计，便于命中题面要求的情形）：
//   - 每条边挂 tail/head 两个门，观察器跨电源组混部，制造共享供电；
//   - 少量反向边（j<i 的有向边），保证方向相反的边真实存在；
//   - 报告只覆盖一部分门，刻意保留未知门，检验“无报告 ≠ 断开”。
func Generate(p Params) (*netmap.Map, error) {
	if p.Segments <= 1 {
		p.Segments = 120
	}
	if p.EdgeFactor <= 0 {
		p.EdgeFactor = 2
	}
	if p.PowerGroups <= 0 {
		p.PowerGroups = 6
	}
	if p.ForbiddenPairs <= 0 {
		p.ForbiddenPairs = 20
	}
	rng := rand.New(rand.NewSource(p.Seed))

	m := &netmap.Map{
		Title:     fmt.Sprintf("synthetic-n%d-seed%d", p.Segments, p.Seed),
		Observers: map[string]*netmap.Observer{},
	}
	for i := 0; i < p.Segments; i++ {
		m.Segments = append(m.Segments, fmt.Sprintf("s%03d", i))
	}
	for g := 0; g < p.PowerGroups; g++ {
		m.Power = append(m.Power, fmt.Sprintf("P%d", g))
	}
	powerOf := func() string { return m.Power[rng.Intn(p.PowerGroups)] }

	// 边：骨架前向边 + 随机弦（约 15% 反向）+ 双端门控。
	for i := 0; i+1 < p.Segments; i++ {
		deg := p.EdgeFactor
		for k := 0; k < deg; k++ {
			j := i + 1 + rng.Intn(p.Segments-i-1)
			if i > 0 && rng.Intn(100) < 15 {
				j = rng.Intn(i) // 反向边
			}
			if j == i {
				continue
			}
			id := fmt.Sprintf("e%05d", len(m.Edges))
			m.Edges = append(m.Edges, &netmap.Edge{
				ID:         id,
				From:       m.Segments[i],
				To:         m.Segments[j],
				PowerGroup: powerOf(),
				Gates:      []netmap.GateSide{netmap.SideTail, netmap.SideHead},
			})
		}
	}

	// 观察器：数量约为边数的 1.2 倍，跨电源混部，天然出现两个观察器共享供电。
	observerCount := len(m.Edges)*6/5 + 1
	observers := make([]string, 0, observerCount)
	for k := 0; k < observerCount; k++ {
		id := fmt.Sprintf("ob%04d", k)
		observers = append(observers, id)
		m.Observers[id] = &netmap.Observer{ID: id, PowerGroup: powerOf()}
	}

	// 报告：约 80% 的门收到报告；其余门保持“无报告=未知”。
	reportSeq := 0
	for _, e := range m.Edges {
		for _, side := range e.Gates {
			if rng.Intn(100) >= 80 {
				continue
			}
			ob := observers[rng.Intn(len(observers))]
			// 多数报告声称停用（关闸证据），约 30% 声称启用（开门）。
			enabled := rng.Intn(100) < 30
			m.Reports = append(m.Reports, &netmap.Report{
				ID:       fmt.Sprintf("r%05d", reportSeq),
				Observer: ob,
				Gate:     netmap.Gate{EdgeID: e.ID, Side: side},
				Enabled:  enabled,
			})
			reportSeq++
		}
	}

	// 禁止网段对：随机抽取不重复的有序对。
	seen := map[[2]string]bool{}
	for len(m.Forbidden) < p.ForbiddenPairs {
		i := rng.Intn(p.Segments)
		j := rng.Intn(p.Segments)
		if i == j {
			continue
		}
		pair := [2]string{m.Segments[i], m.Segments[j]}
		if seen[pair] {
			continue
		}
		seen[pair] = true
		m.Forbidden = append(m.Forbidden, pair)
	}
	if err := m.Finalize(); err != nil {
		return nil, err
	}
	return m, nil
}
