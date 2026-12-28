package sql

// Window functions: ROW_NUMBER/RANK/DENSE_RANK/NTILE/LAG/LEAD/
// FIRST_VALUE/LAST_VALUE/NTH_VALUE/PERCENT_RANK/CUME_DIST and aggregates
// as window functions, with PARTITION BY / ORDER BY and the default
// frame (whole partition without ORDER BY; RANGE UNBOUNDED PRECEDING to
// CURRENT ROW peer group with ORDER BY). Explicit frames in the parser's
// Raw spec are honoured for ROWS/RANGE BETWEEN ... when present.

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sqlparser/ast"

	"github.com/oarkflow/velocity/v2/api"
)

func computeWindows(ctx context.Context, stmt *ast.SelectStmt, work []workRow, b *binder) ([]map[*ast.FuncCall]any, error) {
	// Collect distinct window calls in projection.
	var calls []*ast.FuncCall
	seen := map[*ast.FuncCall]bool{}
	for _, c := range stmt.Columns {
		if c.Star {
			continue
		}
		walkExpr(c.Expr, func(e ast.Expr) {
			if fc, ok := e.(*ast.FuncCall); ok && fc.Over != nil && !seen[fc] {
				seen[fc] = true
				calls = append(calls, fc)
			}
		})
	}
	out := make([]map[*ast.FuncCall]any, len(work))
	for i := range out {
		out[i] = map[*ast.FuncCall]any{}
	}
	namedWindows := map[string]*ast.WindowSpec{}
	for _, w := range stmt.Windows {
		namedWindows[strings.ToLower(w.Name.Unquoted)] = w.Spec
	}
	for _, fc := range calls {
		spec := fc.Over
		if spec.Name != nil {
			named, ok := namedWindows[strings.ToLower(spec.Name.Unquoted)]
			if !ok {
				return nil, fmt.Errorf("sql: unknown window %q", spec.Name.Unquoted)
			}
			merged := *named
			if len(spec.PartitionBy) > 0 {
				merged.PartitionBy = spec.PartitionBy
			}
			if len(spec.OrderBy) > 0 {
				merged.OrderBy = spec.OrderBy
			}
			spec = &merged
		}
		vals, err := computeWindowCall(ctx, fc, spec, work, b)
		if err != nil {
			return nil, err
		}
		for i, v := range vals {
			out[i][fc] = v
		}
	}
	return out, nil
}

func computeWindowCall(ctx context.Context, fc *ast.FuncCall, spec *ast.WindowSpec, work []workRow, b *binder) ([]any, error) {
	name := strings.ToLower(qualifiedName(fc.Name))
	// Partition indices.
	partitions := map[string][]int{}
	var partOrder []string
	for i, w := range work {
		keys := make([]any, len(spec.PartitionBy))
		for j, e := range spec.PartitionBy {
			v, err := evalValue(ctx, e, w.row, b)
			if err != nil {
				return nil, err
			}
			v, _ = unwrapCollated(v)
			keys[j] = v
		}
		k := rowKeyOf(keys)
		if _, ok := partitions[k]; !ok {
			partOrder = append(partOrder, k)
		}
		partitions[k] = append(partitions[k], i)
	}
	result := make([]any, len(work))
	for _, pk := range partOrder {
		idxs := partitions[pk]
		// Order within partition.
		orderKeys := make([][]any, len(idxs))
		orderColls := make([][]string, len(idxs))
		for ii, wi := range idxs {
			orderKeys[ii] = make([]any, len(spec.OrderBy))
			orderColls[ii] = make([]string, len(spec.OrderBy))
			for j, item := range spec.OrderBy {
				v, err := evalValue(ctx, item.Expr, work[wi].row, b)
				if err != nil {
					return nil, err
				}
				v, coll := unwrapCollated(v)
				orderKeys[ii][j] = v
				orderColls[ii][j] = coll
			}
		}
		order := make([]int, len(idxs))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(x, y int) bool {
			return compareOrderKeys(orderKeys[order[x]], orderColls[order[x]], orderKeys[order[y]], orderColls[order[y]], spec.OrderBy, b.sess) < 0
		})
		sortedIdx := make([]int, len(idxs)) // work indices in window order
		sortedKeys := make([][]any, len(idxs))
		for pos, oi := range order {
			sortedIdx[pos] = idxs[oi]
			sortedKeys[pos] = orderKeys[oi]
		}
		// Peer groups (equal ORDER BY keys; whole partition if no ORDER BY).
		peerStart := make([]int, len(sortedIdx))
		peerEnd := make([]int, len(sortedIdx)) // exclusive
		for pos := range sortedIdx {
			start := pos
			for start > 0 && orderKeysEqual(sortedKeys[start-1], sortedKeys[pos]) {
				start--
			}
			end := pos + 1
			for end < len(sortedIdx) && orderKeysEqual(sortedKeys[end], sortedKeys[pos]) {
				end++
			}
			if len(spec.OrderBy) == 0 {
				start, end = 0, len(sortedIdx)
			}
			peerStart[pos], peerEnd[pos] = start, end
		}
		evalArg := func(pos, argIdx int) (any, error) {
			if argIdx >= len(fc.Args) {
				return nil, fmt.Errorf("sql: %s requires %d argument(s)", strings.ToUpper(name), argIdx+1)
			}
			v, err := evalValue(ctx, fc.Args[argIdx], work[sortedIdx[pos]].row, b)
			if err != nil {
				return nil, err
			}
			v, _ = unwrapCollated(v)
			return v, nil
		}
		frame := parseFrame(spec)
		for pos := range sortedIdx {
			wi := sortedIdx[pos]
			var v any
			var err error
			switch name {
			case "row_number":
				v = int64(pos + 1)
			case "rank":
				v = int64(peerStart[pos] + 1)
			case "dense_rank":
				rank := int64(1)
				for p := 1; p <= pos; p++ {
					if !orderKeysEqual(sortedKeys[p-1], sortedKeys[p]) {
						rank++
					}
				}
				v = rank
			case "percent_rank":
				if len(sortedIdx) <= 1 {
					v = float64(0)
				} else {
					v = float64(peerStart[pos]) / float64(len(sortedIdx)-1)
				}
			case "cume_dist":
				v = float64(peerEnd[pos]) / float64(len(sortedIdx))
			case "ntile":
				nv, err2 := evalArg(pos, 0)
				if err2 != nil {
					return nil, err2
				}
				buckets, _ := toInt64(arithOperand(nv))
				if buckets < 1 {
					return nil, fmt.Errorf("sql: NTILE requires a positive bucket count")
				}
				// distribute remainder to early buckets
				base := int64(len(sortedIdx)) / buckets
				rem := int64(len(sortedIdx)) % buckets
				p := int64(pos)
				bucket := int64(1)
				for bucket <= buckets {
					size := base
					if bucket <= rem {
						size++
					}
					if p < size {
						break
					}
					p -= size
					bucket++
				}
				v = bucket
			case "lag", "lead":
				offset := int64(1)
				if len(fc.Args) >= 2 {
					ov, err2 := evalArg(pos, 1)
					if err2 != nil {
						return nil, err2
					}
					offset, _ = toInt64(arithOperand(ov))
				}
				target := int64(pos) - offset
				if name == "lead" {
					target = int64(pos) + offset
				}
				if target < 0 || target >= int64(len(sortedIdx)) {
					if len(fc.Args) >= 3 {
						v, err = evalArg(pos, 2)
					} else {
						v = nil
					}
				} else {
					v, err = evalArg(int(target), 0)
				}
			case "first_value":
				start, _ := frameBounds(frame, pos, peerStart, peerEnd, len(sortedIdx), len(spec.OrderBy) > 0)
				v, err = evalArg(start, 0)
			case "last_value":
				_, end := frameBounds(frame, pos, peerStart, peerEnd, len(sortedIdx), len(spec.OrderBy) > 0)
				v, err = evalArg(end-1, 0)
			case "nth_value":
				nv, err2 := evalArg(pos, 1)
				if err2 != nil {
					return nil, err2
				}
				n, _ := toInt64(arithOperand(nv))
				start, end := frameBounds(frame, pos, peerStart, peerEnd, len(sortedIdx), len(spec.OrderBy) > 0)
				if n < 1 || start+int(n)-1 >= end {
					v = nil
				} else {
					v, err = evalArg(start+int(n)-1, 0)
				}
			default:
				// Aggregate as window function over the frame.
				if !isBuiltinAggregate(name) && !(b.sess != nil && b.sess.eng != nil && b.sess.eng.isAggregateName(name)) {
					return nil, fmt.Errorf("sql: no such window function: %s", name)
				}
				start, end := frameBounds(frame, pos, peerStart, peerEnd, len(sortedIdx), len(spec.OrderBy) > 0)
				frameRows := make([]api.Row, 0, end-start)
				for p := start; p < end; p++ {
					frameRows = append(frameRows, work[sortedIdx[p]].row)
				}
				ab := *b
				ab.agg = &aggContext{rows: frameRows, base: b}
				aggCall := *fc
				aggCall.Over = nil
				v, err = computeAggregateCall(ctx, &aggCall, &ab)
			}
			if err != nil {
				return nil, err
			}
			result[wi] = v
		}
	}
	return result, nil
}

func orderKeysEqual(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == nil && b[i] == nil {
			continue
		}
		if !valuesEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

type windowFrame struct {
	kind      string // "", "rows", "range", "groups"
	startKind string // unbounded-preceding, preceding, current, following, unbounded-following
	startN    int64
	endKind   string
	endN      int64
	explicit  bool
}

func parseFrame(spec *ast.WindowSpec) windowFrame {
	raw := strings.ToUpper(string(spec.Raw))
	if raw == "" {
		return windowFrame{}
	}
	// Raw may contain the whole OVER body; look for frame keywords.
	f := windowFrame{explicit: true, startKind: "unbounded-preceding", endKind: "current"}
	switch {
	case strings.Contains(raw, "ROWS"):
		f.kind = "rows"
	case strings.Contains(raw, "GROUPS"):
		f.kind = "groups"
	case strings.Contains(raw, "RANGE"):
		f.kind = "range"
	default:
		return windowFrame{}
	}
	parseBound := func(s string) (string, int64) {
		s = strings.TrimSpace(s)
		switch {
		case strings.Contains(s, "UNBOUNDED PRECEDING"):
			return "unbounded-preceding", 0
		case strings.Contains(s, "UNBOUNDED FOLLOWING"):
			return "unbounded-following", 0
		case strings.Contains(s, "CURRENT ROW"):
			return "current", 0
		case strings.Contains(s, "PRECEDING"):
			fields := strings.Fields(s)
			n, _ := strconv.ParseInt(fields[0], 10, 64)
			return "preceding", n
		case strings.Contains(s, "FOLLOWING"):
			fields := strings.Fields(s)
			n, _ := strconv.ParseInt(fields[0], 10, 64)
			return "following", n
		}
		return "current", 0
	}
	if idx := strings.Index(raw, "BETWEEN"); idx >= 0 {
		rest := raw[idx+len("BETWEEN"):]
		if andIdx := strings.Index(rest, " AND "); andIdx >= 0 {
			f.startKind, f.startN = parseBound(rest[:andIdx])
			f.endKind, f.endN = parseBound(rest[andIdx+5:])
		}
	} else {
		// shorthand: ROWS n PRECEDING / RANGE UNBOUNDED PRECEDING etc.
		kindIdx := strings.Index(raw, strings.ToUpper(f.kind))
		rest := raw[kindIdx+len(f.kind):]
		f.startKind, f.startN = parseBound(rest)
		f.endKind = "current"
	}
	return f
}

func frameBounds(f windowFrame, pos int, peerStart, peerEnd []int, n int, hasOrder bool) (int, int) {
	if !f.explicit {
		if hasOrder {
			return 0, peerEnd[pos]
		}
		return 0, n
	}
	bound := func(kind string, num int64, isStart bool) int {
		switch kind {
		case "unbounded-preceding":
			return 0
		case "unbounded-following":
			return n
		case "current":
			if f.kind == "range" || f.kind == "groups" {
				if isStart {
					return peerStart[pos]
				}
				return peerEnd[pos]
			}
			if isStart {
				return pos
			}
			return pos + 1
		case "preceding":
			if f.kind == "groups" {
				// count peer groups back
				p := peerStart[pos]
				for g := int64(0); g < num && p > 0; g++ {
					p = peerStart[p-1]
				}
				if isStart {
					return p
				}
				return peerEnd[p]
			}
			if isStart {
				return maxInt(0, pos-int(num))
			}
			return maxInt(0, pos-int(num)+1)
		case "following":
			if f.kind == "groups" {
				p := peerEnd[pos]
				for g := int64(0); g < num && p < n; g++ {
					p = peerEnd[p]
				}
				if isStart {
					return peerStart[minInt(p, n-1)]
				}
				return p
			}
			if isStart {
				return minInt(n, pos+int(num))
			}
			return minInt(n, pos+int(num)+1)
		}
		return pos
	}
	start := bound(f.startKind, f.startN, true)
	end := bound(f.endKind, f.endN, false)
	if start < 0 {
		start = 0
	}
	if end > n {
		end = n
	}
	if end < start {
		end = start
	}
	return start, end
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
