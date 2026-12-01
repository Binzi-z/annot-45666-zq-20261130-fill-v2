package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	fixture "example.com/defensive/task45666"
)

func main() {
	var (
		jsonOut = flag.Bool("json", false, "emit machine-readable JSON")
		synth   = flag.Bool("synthetic", false, "analyze the built-in deterministic synthetic network")
		cloud   = flag.Int("cloud", 8, "synthetic network: number of sources and of sinks")
		impact  = flag.Bool("impact", false, "also report single-edge state-change impact (synthetic)")
		outPath = flag.String("out", "", "write output to file instead of stdout")
	)
	flag.Parse()

	if err := run(*jsonOut, *synth, *cloud, *impact, *outPath, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "validator:", err)
		os.Exit(1)
	}
}

func run(jsonOut, synth bool, cloud int, impact bool, outPath string, args []string) error {
	type job struct {
		id  string
		net *fixture.Network
	}
	var jobs []job
	if synth {
		jobs = append(jobs, job{id: fmt.Sprintf("synthetic-cloud%d", cloud), net: fixture.BuildSyntheticNetwork(cloud)})
	} else {
		data, err := readInput(args)
		if err != nil {
			return err
		}
		cases, err := fixture.UnmarshalCaseFile(data)
		if err != nil {
			return err
		}
		for _, c := range cases {
			jobs = append(jobs, job{id: c.ID, net: c.Input})
		}
	}

	type result struct {
		ID     string          `json:"id"`
		Report *fixture.Report `json:"report"`
		Impact []fixture.EdgeImpact
	}
	var results []result
	for _, j := range jobs {
		r := result{ID: j.id, Report: fixture.Analyze(j.net)}
		if synth && impact {
			r.Impact = fixture.AllSingleChangeImpacts(j.net)
		}
		results = append(results, r)
	}

	var text string
	if jsonOut {
		text = renderJSON(results)
	} else {
		var b strings.Builder
		for i, r := range results {
			if len(results) > 1 {
				fmt.Fprintf(&b, "########## 案例 %s ##########\n", r.ID)
			}
			b.WriteString(renderText(r.Report))
			if synth && impact {
				b.WriteString(renderImpact(r.Impact))
			}
			if i < len(results)-1 {
				b.WriteString("\n")
			}
		}
		text = b.String()
	}

	if outPath != "" {
		return os.WriteFile(outPath, []byte(text), 0o644)
	}
	fmt.Print(text)
	return nil
}

func readInput(args []string) ([]byte, error) {
	if len(args) == 0 || args[0] == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(args[0])
}

func renderJSON(results any) string {
	b, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		// 结果仅含可序列化类型，走到这里属于程序缺陷。
		panic(err)
	}
	return string(b) + "\n"
}

func renderText(r *fixture.Report) string {
	var b strings.Builder

	// 矛盾优先：只要存在互斥报告，先单独成段，并声明受影响对不给隔离结论。
	if r.HasContradiction {
		b.WriteString("== 矛盾报告（优先于隔离结论） ==\n")
		for _, c := range r.Contradictions {
			fmt.Fprintf(&b, "  [!] 边 %s: %s=%s 与 %s=%s 互斥，不能同时成立\n",
				c.EdgeID, c.ObserverA, c.StateA, c.ObserverB, c.StateB)
			fmt.Fprintf(&b, "      %s\n", c.Reason)
		}
		b.WriteString("  涉及这些边的网段对不输出隔离结论，请先消除报告矛盾。\n\n")
	} else {
		b.WriteString("== 一致性检查 ==\n  未发现互斥局部报告。\n\n")
	}

	fmt.Fprintf(&b, "物理故障（供电）组: %s\n", joinOr(r.FaultGroups, "(无)"))
	fmt.Fprintf(&b, "穷举交叉校验: %v\n\n", r.Exhaustive)

	for _, p := range r.Pairs {
		fmt.Fprintf(&b, "== 禁断网段对 %s -> %s ==\n", p.Source, p.Target)
		if p.SuppressedByContradiction {
			b.WriteString("  结论: 抑制（相关边报告矛盾），不给隔离断面。\n\n")
			continue
		}
		fmt.Fprintf(&b, "  基线悲观可达(unknown 视作可通行): %v\n", p.BaselineReachable)
		fmt.Fprintf(&b, "  单故障鲁棒可证明隔离: %v\n", p.Robust)
		if p.Robust {
			fmt.Fprintf(&b, "  鲁棒最少探针(%d): %s\n", len(p.MinRobustProbes), joinOr(p.MinRobustProbes, "(空)"))
			fmt.Fprintf(&b, "  对应断面边: %s\n", joinOr(p.RobustProbeCut, "(无)"))
		}
		for _, s := range p.Scenarios {
			label := "无故障基线"
			if s.FaultGroup != "" {
				label = "故障组 " + s.FaultGroup + " 失联"
			}
			fmt.Fprintf(&b, "  [%s]\n", label)
			if len(s.HiddenProbes) > 0 {
				fmt.Fprintf(&b, "    隐去探针: %s\n", joinOr(s.HiddenProbes, ""))
			}
			e := s.Evidence
			if !e.Provable {
				fmt.Fprintf(&b, "    可证明: 否 — %s\n", e.Reason)
				continue
			}
			if len(e.CutEdgeIDs) == 0 {
				fmt.Fprintf(&b, "    最小断面: 空（本就不可达，无需探针）\n")
			} else {
				fmt.Fprintf(&b, "    最小隔离断面(规模 %d): %s\n", e.Size, joinOr(e.CutEdgeIDs, ""))
			}
			if len(e.Probes) > 0 {
				names := make([]string, len(e.Probes))
				for i, pr := range e.Probes {
					names[i] = fmt.Sprintf("%s[%s]=%s", pr.Name, pr.PowerGroup, pr.Report)
				}
				fmt.Fprintf(&b, "    存活替代证据探针: %s\n", strings.Join(names, ", "))
			}
			fmt.Fprintf(&b, "    说明: %s\n", e.Reason)
		}
		b.WriteString("\n")
	}

	if len(r.CompletionChecks) > 0 {
		b.WriteString("== 补全状态穷举交叉校验（小图参考） ==\n")
		for _, c := range r.CompletionChecks {
			mode := "全量枚举"
			if !c.Exhaustive {
				mode = "仅最不利补全(超阈值降级)"
			}
			fmt.Fprintf(&b, "  %s->%s: unknown边=%s 模式=%s 补全数=%d 最不利补全不可达=%v 与割算法一致=%v\n",
				c.Source, c.Target, joinOr(c.UnknownEdges, "(无)"), mode, c.Completions,
				c.AllUnreachable, c.MatchesCut)
		}
	}
	return b.String()
}

func renderImpact(impacts []fixture.EdgeImpact) string {
	var b strings.Builder
	b.WriteString("\n== 单条状态变化影响（每条边翻转一次，受影响禁断网段对数） ==\n")
	var affected int
	for _, im := range impacts {
		if im.PairCount > 0 {
			affected++
		}
		fmt.Fprintf(&b, "  边 %s (%s->%s): %s->%s 影响网段对数=%d 首对可达 %v->%v\n",
			im.EdgeID, im.From, im.To, im.ChangedFrom, im.ChangedTo,
			im.PairCount, im.BeforeReachable, im.AfterReachable)
	}
	fmt.Fprintf(&b, "  汇总: 共 %d 条边，其中 %d 条翻转会改变至少一个禁断对结论。\n",
		len(impacts), affected)
	return b.String()
}

func joinOr(xs []string, or string) string {
	if len(xs) == 0 {
		return or
	}
	return strings.Join(xs, ", ")
}
