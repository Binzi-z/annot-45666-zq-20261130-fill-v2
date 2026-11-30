// 命令行入口：离线隔离验证器。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"example.com/defensive/task45666/internal/gen"
	"example.com/defensive/task45666/internal/netmap"
)

func main() {
	var (
		mapPath  = flag.String("map", "", "地图 JSON 文件（富模式、简化单例或 fixture.json 多用例）")
		asJSON   = flag.Bool("json", false, "输出结构化 JSON 而非文本报告")
		simple   = flag.Bool("fixture", false, "把 -map 文件按发布用例简化模式解析")
		genLarge = flag.Bool("generate", false, "不读文件，生成确定性大图并评估")
		segments = flag.Int("segments", 120, "大图网段数")
		factor   = flag.Int("edge-factor", 2, "大图每网段平均出边数")
		groups   = flag.Int("power-groups", 6, "大图电源（故障）组数")
		pairs    = flag.Int("pairs", 20, "大图禁止网段对数")
		seed     = flag.Int64("seed", 20261201, "大图随机种子")
	)
	flag.Parse()

	var maps []*netmap.Map
	switch {
	case *genLarge:
		m, err := gen.Generate(gen.Params{
			Segments: *segments, EdgeFactor: *factor, PowerGroups: *groups,
			ForbiddenPairs: *pairs, Seed: *seed,
		})
		if err != nil {
			fatal(err)
		}
		maps = []*netmap.Map{m}
	case *mapPath != "":
		var err error
		if *simple {
			data, rerr := os.ReadFile(*mapPath)
			if rerr != nil {
				fatal(rerr)
			}
			var in netmap.SimpleInput
			if err := json.Unmarshal(data, &in); err != nil {
				fatal(err)
			}
			m, err := netmap.LoadSimple(in)
			if err != nil {
				fatal(err)
			}
			maps = []*netmap.Map{m}
		} else {
			maps, err = netmap.LoadFile(*mapPath)
			if err != nil {
				fatal(err)
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "用法: validator -map <地图.json> [-json] | -generate [规模参数]")
		flag.PrintDefaults()
		os.Exit(2)
	}

	reports := make([]map[string]any, 0, len(maps))
	for _, m := range maps {
		reports = append(reports, evaluateOne(m))
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if len(reports) == 1 {
			if err := enc.Encode(reports[0]); err != nil {
				fatal(err)
			}
		} else if err := enc.Encode(reports); err != nil {
			fatal(err)
		}
		return
	}
	for i, m := range maps {
		if i > 0 {
			fmt.Println(strings.Repeat("=", 78))
		}
		printText(m, reports[i])
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}

// evaluateOne 跑完单张地图的全部评估并组装可序列化结果。
func evaluateOne(m *netmap.Map) map[string]any {
	start := time.Now()
	pairReports := m.EvaluateAll()
	impacts := m.Sensitivity()
	globalProbes := m.MinimumGlobalProbes()

	globalContradictions := map[string]any{}
	anyContradiction := false
	seenContradiction := map[string]bool{} // 跨场景去重，避免同一矛盾重复列出
	for _, pr := range pairReports {
		if len(pr.BlockedBy) > 0 {
			anyContradiction = true
			var deduped []map[string]any
			for _, dto := range contradictionsDTO(pr.BlockedBy) {
				key := pr.From + "->" + pr.To + "|" + dto["gate"].(string)
				if seenContradiction[key] {
					continue
				}
				seenContradiction[key] = true
				deduped = append(deduped, dto)
			}
			if len(deduped) > 0 {
				globalContradictions[pr.From+"->"+pr.To] = deduped
			}
		}
	}

	var globalProbeDTO any
	if globalProbes != nil {
		globalProbeDTO = globalProbes // nil 保持 untyped nil -> JSON null，表示不可解
	}
	out := map[string]any{
		"title":               m.Title,
		"segments":            m.Segments,
		"faultGroups":         m.FaultGroups(),
		"edgeCount":           len(m.Edges),
		"gateCount":           len(m.AllGates()),
		"observerCount":       len(m.Observers),
		"reportCount":         len(m.Reports),
		"forbiddenPairCount":  len(m.Forbidden),
		"hasContradiction":    anyContradiction,
		"contradictions":      globalContradictions,
		"pairs":               pairReportsDTO(pairReports),
		"minimumGlobalProbes": globalProbeDTO,
		"sensitivity":         sensitivityDTO(impacts),
		"elapsedMillis":       time.Since(start).Milliseconds(),
	}
	return out
}

func contradictionsDTO(cs []netmap.Contradiction) []map[string]any {
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		out = append(out, map[string]any{
			"gate":    c.Gate.String(),
			"reports": []string{c.Reports[0].ID, c.Reports[1].ID},
			"message": fmt.Sprintf("门控 %s 上报告 %s(启用) 与 %s(停用) 不能同时成立",
				c.Gate, c.Reports[0].ID, c.Reports[1].ID),
		})
	}
	return out
}

func pairReportsDTO(prs []*netmap.PairReport) []map[string]any {
	out := make([]map[string]any, 0, len(prs))
	for _, pr := range prs {
		scenarios := make([]map[string]any, 0, len(pr.Scenarios))
		for _, sv := range pr.Scenarios {
			sc := map[string]any{
				"faultGroup": faultLabel(sv.FaultGroup),
				"status":     sv.Status,
			}
			if len(sv.Contradictions) > 0 {
				sc["contradictions"] = contradictionsDTO(sv.Contradictions)
			}
			if len(sv.Cut) > 0 {
				cuts := make([]map[string]any, 0, len(sv.Cut))
				for _, ce := range sv.Cut {
					cuts = append(cuts, cutDTO(ce))
				}
				sc["minimumCut"] = cuts
			}
			sc["cutSize"] = len(sv.Cut)
			if len(sv.WitnessPath) > 0 {
				sc["witnessPath"] = sv.WitnessPath
			}
			scenarios = append(scenarios, sc)
		}
		var probes any
		if pr.RequiredProbes != nil {
			probes = pr.RequiredProbes
		} // nil 保持 untyped nil -> JSON null，表示不可解；空切片 [] 表示零探针
		out = append(out, map[string]any{
			"pair":           pr.From + " -> " + pr.To,
			"robust":         pr.Robust,
			"blockedBy":      contradictionsDTO(pr.BlockedBy),
			"requiredProbes": probes,
			"scenarios":      scenarios,
		})
	}
	return out
}

func cutDTO(ce netmap.CutEdge) map[string]any {
	c := map[string]any{
		"edge":       ce.EdgeID,
		"from":       ce.From,
		"to":         ce.To,
		"powerGroup": ce.PowerGroup,
		"reason":     ce.Reason,
	}
	if ce.Reason == netmap.ReasonGateClosed {
		gates := make([]map[string]any, 0, len(ce.ClosedGates))
		for _, ev := range ce.ClosedGates {
			ids := make([]string, 0, len(ev.Reports))
			for _, r := range ev.Reports {
				ids = append(ids, r.ID)
			}
			gates = append(gates, map[string]any{"gate": ev.Gate.String(), "closedByReports": ids})
		}
		c["closedGates"] = gates
	}
	return c
}

func sensitivityDTO(impacts []netmap.GateImpact) []map[string]any {
	out := make([]map[string]any, 0, len(impacts))
	for _, gi := range impacts {
		kind := "force-open"
		if gi.ForceClosed {
			kind = "force-closed"
		}
		out = append(out, map[string]any{
			"gate":          gi.Gate.String(),
			"change":        kind,
			"affectedCount": gi.AffectedCount,
			"affectedPairs": gi.AffectedPairs,
		})
	}
	return out
}

func faultLabel(f string) string {
	if f == "" {
		return "none"
	}
	return f
}

func printText(m *netmap.Map, report map[string]any) {
	fmt.Printf("地图: %s  网段=%d 边=%d 门=%d 观察器=%d 报告=%d 故障组=%v\n",
		m.Title, len(m.Segments), len(m.Edges), len(m.AllGates()), len(m.Observers),
		len(m.Reports), m.FaultGroups())

	if report["hasContradiction"].(bool) {
		fmt.Println("\n!! 优先结论：存在互相矛盾的局部报告，以下网段对不给隔离结论")
		for pair, dto := range report["contradictions"].(map[string]any) {
			for _, c := range dto.([]map[string]any) {
				fmt.Printf("   矛盾: 网段对 %s  门控 %s  报告 %s\n", pair, c["gate"], c["reports"])
			}
		}
	}

	for _, p := range report["pairs"].([]map[string]any) {
		probeText := "不可解（矛盾或信息不足）"
		if p["requiredProbes"] != nil {
			probeText = fmt.Sprintf("%v", p["requiredProbes"])
		}
		fmt.Printf("\n禁止网段对 %s  稳健=%v  最小探针=%s\n", p["pair"], p["robust"], probeText)
		for _, sc := range p["scenarios"].([]map[string]any) {
			fmt.Printf("  故障假设 %-6s 结论=%s\n", sc["faultGroup"], sc["status"])
			switch sc["status"] {
			case netmap.VerdictContradiction:
				for _, c := range sc["contradictions"].([]map[string]any) {
					fmt.Printf("      矛盾门控 %s: %s\n", c["gate"], c["reports"])
				}
			case netmap.VerdictIsolated:
				cuts, _ := sc["minimumCut"].([]map[string]any)
				fmt.Printf("      最小隔离断面(%d):\n", sc["cutSize"])
				if len(cuts) == 0 {
					fmt.Println("        - 空断面：该网段对在拓扑上本就不可达，无需任何探针")
				}
				for _, c := range cuts {
					if c["reason"] == netmap.ReasonPowerDead {
						fmt.Printf("        - 边 %s(%s->%s) 断电，电源组 %s 失联【故障下替代证据】\n",
							c["edge"], c["from"], c["to"], c["powerGroup"])
					} else {
						parts := make([]string, 0)
						for _, g := range c["closedGates"].([]map[string]any) {
							parts = append(parts, fmt.Sprintf("%s 由报告 %v 关死", g["gate"], g["closedByReports"]))
						}
						fmt.Printf("        - 边 %s(%s->%s) 门控关闭: %s\n", c["edge"], c["from"], c["to"], strings.Join(parts, "；"))
					}
				}
			case netmap.VerdictUnverified:
				fmt.Printf("      无法证实隔离；可能路径(未知门按可开放处理): %v\n", sc["witnessPath"])
			}
		}
	}

	if report["minimumGlobalProbes"] == nil {
		fmt.Println("\n全局最小共享探针集: 不可解（存在矛盾或信息不足，任何探针集都无法覆盖全部场景）")
	} else {
		fmt.Printf("\n全局最小共享探针集: %v\n", report["minimumGlobalProbes"])
	}
	fmt.Println("单条状态变化影响（敏感性，仅列影响非零项）:")
	anyImpact := false
	for _, s := range report["sensitivity"].([]map[string]any) {
		if s["affectedCount"].(int) > 0 {
			anyImpact = true
			fmt.Printf("  门控 %-14s %-12s 影响网段对数=%d\n", s["gate"], s["change"], s["affectedCount"])
		}
	}
	if !anyImpact {
		fmt.Println("  （无门控翻转会改变任何网段对结论）")
	}
	fmt.Printf("耗时 %d ms\n", report["elapsedMillis"])
}
