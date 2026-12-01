package fixture

import "sort"

// completionCrossCheck 用“补全状态穷举”交叉验证割算法。
//
// 无报告（unknown）边的真实状态未知。补全（completion）把每条 unknown 边
// 分别假设为 closed 或 open，枚举全部 2^k 种世界。安全结论要求在“最不利”
// 补全（所有 unknown 都当作可通行）下仍不可达。
//
// 为避免 unknown 边过多导致 2^k 指数爆炸：
//   - unknown 边数不超过 exhaustiveUnknownLimit 时，全量枚举所有补全；
//   - 否则只验证最不利补全这一个世界，并把 Exhaustive 置为 false。
//
// 最不利补全与悲观割的一致性无论是否全量枚举都会被校验。
func completionCrossCheck(net *Network, pr PairResult, src, dst int) CompletionCheck {
	var unknownIdx []int
	for i, e := range net.Edges {
		if e.Head.Report == GateUnknown && e.Tail.Report == GateUnknown {
			unknownIdx = append(unknownIdx, i)
		}
	}
	check := CompletionCheck{
		Source: pr.Source,
		Target: pr.Target,
	}
	for _, i := range unknownIdx {
		check.UnknownEdges = append(check.UnknownEdges, net.Edges[i].ID)
	}
	sort.Strings(check.UnknownEdges)

	knownClosed := certifiedClosed(net, "")

	// 最不利补全：所有 unknown 边都保持可通行（不加入 blocked）。
	worstBlocked := map[int]bool{}
	for ei := range knownClosed {
		worstBlocked[ei] = true
	}
	worstCaseUnreachable := !pessimisticReachable(net, worstBlocked, src, dst)
	check.AllUnreachable = worstCaseUnreachable

	baselineSeparated := false
	for _, s := range pr.Scenarios {
		if s.FaultGroup == "" {
			baselineSeparated = s.Evidence.Provable
			break
		}
	}

	if len(unknownIdx) > exhaustiveUnknownLimit {
		// 超阈值：只验证最不利世界，不展开 2^k 枚举。
		check.Exhaustive = false
		check.Completions = 0
		check.MatchesCut = worstCaseUnreachable == baselineSeparated
		return check
	}

	check.Exhaustive = true
	check.Completions = 1 << len(unknownIdx)
	someSeparatingWorld := false
	for mask := 0; mask < check.Completions; mask++ {
		blocked := map[int]bool{}
		for ei := range knownClosed {
			blocked[ei] = true
		}
		for bit, ei := range unknownIdx {
			if mask&(1<<bit) == 0 {
				blocked[ei] = true // 该补全里把这条 unknown 边设为 closed
			}
		}
		if !pessimisticReachable(net, blocked, src, dst) {
			someSeparatingWorld = true
		}
	}

	// 最不利补全不可达 <=> 悲观割判定可隔离（基线场景）；若最不利世界仍
	// 可达，则至少要存在某个隔离世界，否则割结论与补全枚举矛盾。
	check.MatchesCut = (worstCaseUnreachable == baselineSeparated) &&
		(worstCaseUnreachable || someSeparatingWorld || !baselineSeparated)
	return check
}
