package sql

// Declared indexes.
//
// A table gets indexes only from: CREATE INDEX, UNIQUE constraints
// (auto-named unique indexes), the legacy auto-index compat policy
// (Schema.AutoIndex — migrated legacy tables or WithAutoIndexes(true)),
// or expression/partial index definitions. There is no index on every
// column by default: a C-column insert writes 1 row + len(indexes)
// entries, not 1+2C.
//
// Key layout:
//   sql/<table>/idx/<index>/<tuple-key>/<pk>       equality entries
//   sql/<table>/rangeidx/<index>/<tuple-enc>/<pk>  range entries
// tuple-key is the escaped valueKey of each column joined by '/'
// (valueKey is type-tagged and exact: 1, 1.0 and Decimal(1) share a
// bucket; '1' does not; 9007199254740993 differs from ...992).
// The planner only narrows candidate rows; the full WHERE is always
// re-evaluated, so an index can cost time but never correctness —
// provided entries are maintained on every write path, which
// indexRow/unindexRow centralize.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/oarkflow/sqlparser/ast"
	"github.com/oarkflow/sqlparser/lexer"

	"github.com/oarkflow/velocity/v2/api"
)

var (
	debugIndexedLookups      int64
	debugFullTableScans      int64
	debugRangeIndexedLookups int64
	debugRangeRowsFetched    int64
)

func incrIndexedLookups()            { atomic.AddInt64(&debugIndexedLookups, 1) }
func incrFullTableScans()            { atomic.AddInt64(&debugFullTableScans, 1) }
func incrRangeIndexedLookup()        { atomic.AddInt64(&debugRangeIndexedLookups, 1) }
func addRangeRowsFetched(n int64)    { atomic.AddInt64(&debugRangeRowsFetched, n) }
func loadIndexedLookups() int64      { return atomic.LoadInt64(&debugIndexedLookups) }
func loadFullTableScans() int64      { return atomic.LoadInt64(&debugFullTableScans) }
func loadRangeIndexedLookups() int64 { return atomic.LoadInt64(&debugRangeIndexedLookups) }
func loadRangeRowsFetched() int64    { return atomic.LoadInt64(&debugRangeRowsFetched) }

// effectiveIndexes returns declared indexes plus synthesized auto indexes
// under the legacy/compat policy.
func effectiveIndexes(schema *Schema) []IndexDef {
	out := append([]IndexDef{}, schema.Indexes...)
	if schema.AutoIndex {
		for _, c := range schema.Columns {
			out = append(out, IndexDef{Name: "__auto_" + c.Name, Columns: []string{c.Name}})
		}
	}
	return out
}

func idxPrefix(table, index string) string {
	return "sql/" + keyComponent(table) + "/idx/" + keyComponent(index) + "/"
}
func rangeIdxPrefix(table, index string) string {
	return "sql/" + keyComponent(table) + "/rangeidx/" + keyComponent(index) + "/"
}

func escapeKeyPart(s string) string {
	if !strings.ContainsAny(s, "%/") {
		return s
	}
	return strings.NewReplacer("%", "%25", "/", "%2F").Replace(s)
}

// indexValueKey is the bucket fragment for one value.
func indexValueKey(v any) string {
	return escapeKeyPart(valueKey(v))
}

func tupleKey(vals []any) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = indexValueKey(v)
	}
	return strings.Join(parts, "/")
}

// indexValues evaluates an index's column/expression values for a row.
// ok=false when any value is NULL (NULLs are not indexed; unique NULLs
// are distinct) or a partial-index predicate is not TRUE.
func indexValues(ctx context.Context, schema *Schema, idx IndexDef, row api.Row) ([]any, bool, error) {
	sess := sessFrom(ctx)
	b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
	if idx.PartialExpr != "" {
		expr, err := deserializeExpr(idx.PartialExpr)
		if err != nil {
			return nil, false, err
		}
		val, known, err := evalBool(ctx, expr, row, b)
		if err != nil {
			return nil, false, err
		}
		if !known || !val {
			return nil, false, nil
		}
	}
	vals := make([]any, len(idx.Columns))
	for i, col := range idx.Columns {
		var v any
		if i < len(idx.Exprs) && idx.Exprs[i] != "" {
			expr, err := deserializeExpr(idx.Exprs[i])
			if err != nil {
				return nil, false, err
			}
			v, err = evalValue(ctx, expr, row, b)
			if err != nil {
				return nil, false, err
			}
			v, _ = unwrapCollated(v)
		} else {
			v = row[col]
		}
		if v == nil {
			return nil, false, nil
		}
		// Collation-aware bucket: nocase indexes bucket case-folded.
		if colDef, ok := schema.column(col); ok && colDef.Collation != "" && sess != nil && sess.eng != nil {
			if s, isStr := v.(string); isStr {
				if strings.EqualFold(colDef.Collation, "nocase") {
					v = strings.ToLower(s)
				}
			}
		}
		vals[i] = v
	}
	return vals, true, nil
}

func indexEntryKeys(ctx context.Context, schema *Schema, idx IndexDef, pk string, row api.Row) (eqKey, rangeKey string, ok bool, err error) {
	vals, present, err := indexValues(ctx, schema, idx, row)
	if err != nil || !present {
		return "", "", false, err
	}
	sess := sessFrom(ctx)
	if idx.Method != "" && sess != nil && sess.eng != nil {
		method, found := sess.eng.indexMethod(idx.Method)
		if !found {
			return "", "", false, fmt.Errorf("sql: unknown index method %q", idx.Method)
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			enc, err := method.Encode(v)
			if err != nil {
				return "", "", false, err
			}
			parts[i] = escapeKeyPart(enc)
		}
		eqKey = idxPrefix(schema.Table, idx.Name) + strings.Join(parts, "/") + "/" + pk
		if method.RangeCapable() {
			rangeKey = rangeIdxPrefix(schema.Table, idx.Name) + encodeRangeTuple(vals) + pk
		}
		return eqKey, rangeKey, true, nil
	}
	eqKey = idxPrefix(schema.Table, idx.Name) + tupleKey(vals) + "/" + pk
	rangeKey = rangeIdxPrefix(schema.Table, idx.Name) + encodeRangeTuple(vals) + pk
	return eqKey, rangeKey, true, nil
}

// indexRow adds entries for every effective index. Returns the keys
// written so statement atomicity can undo precisely.
func indexRow(ctx context.Context, kv api.KVService, schema *Schema, pk string, row api.Row) ([]string, error) {
	var keys []string
	for _, idx := range effectiveIndexes(schema) {
		eqKey, rangeKey, ok, err := indexEntryKeys(ctx, schema, idx, pk, row)
		if err != nil {
			return keys, err
		}
		if !ok {
			continue
		}
		if err := kv.Put(ctx, eqKey, []byte(pk)); err != nil {
			return keys, err
		}
		keys = append(keys, eqKey)
		if rangeKey != "" {
			if err := kv.Put(ctx, rangeKey, []byte(pk)); err != nil {
				return keys, err
			}
			keys = append(keys, rangeKey)
		}
	}
	return keys, nil
}

func unindexRow(ctx context.Context, kv api.KVService, schema *Schema, pk string, row api.Row) error {
	for _, idx := range effectiveIndexes(schema) {
		eqKey, rangeKey, ok, err := indexEntryKeys(ctx, schema, idx, pk, row)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := kv.Delete(ctx, eqKey); err != nil {
			return err
		}
		if rangeKey != "" {
			if err := kv.Delete(ctx, rangeKey); err != nil {
				return err
			}
		}
	}
	return nil
}

// scanKeysPrefix walks keys under prefix (streaming when available).
func scanKeysPrefix(ctx context.Context, kv api.KVService, prefix string, fn func(string) (bool, error)) error {
	if ss, ok := kv.(api.KVStreamScanner); ok {
		return ss.ScanKeysStream(ctx, prefix, fn)
	}
	cursor := ""
	for {
		items, next, err := kv.Scan(ctx, prefix, 1000, cursor)
		if err != nil {
			return err
		}
		keys := make([]string, 0, len(items))
		for k := range items {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			keep, err := fn(k)
			if err != nil {
				return err
			}
			if !keep {
				return nil
			}
		}
		if next == "" {
			return nil
		}
		cursor = next
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// indexLookupPKs returns PKs whose index tuple starts with eqVals.
func indexLookupPKs(ctx context.Context, kv api.KVService, schema *Schema, idx IndexDef, eqVals []any) ([]string, error) {
	prefix := idxPrefix(schema.Table, idx.Name) + tupleKey(eqVals) + "/"
	if idx.Method != "" {
		sess := sessFrom(ctx)
		if sess == nil || sess.eng == nil {
			return nil, fmt.Errorf("sql: index method %q requires an engine session", idx.Method)
		}
		method, found := sess.eng.indexMethod(idx.Method)
		if !found {
			return nil, fmt.Errorf("sql: unknown index method %q", idx.Method)
		}
		parts := make([]string, len(eqVals))
		for i, v := range eqVals {
			enc, err := method.Encode(v)
			if err != nil {
				return nil, err
			}
			parts[i] = escapeKeyPart(enc)
		}
		prefix = idxPrefix(schema.Table, idx.Name) + strings.Join(parts, "/") + "/"
	}
	remaining := len(idx.Columns) - len(eqVals)
	var pks []string
	err := scanKeysPrefix(ctx, kv, prefix, func(k string) (bool, error) {
		suffix := strings.TrimPrefix(k, prefix)
		parts := strings.Split(suffix, "/")
		if len(parts) <= remaining {
			return true, nil
		}
		pks = append(pks, strings.Join(parts[remaining:], "/"))
		return true, nil
	})
	return pks, err
}

// ---- planner candidate extraction ----

type indexPlan struct {
	idx      IndexDef
	eqVals   []any
	eqCols   []string
	rangeCol string
	rangeOp  string // < <= > >= like-prefix
	rangeVal any
	inVals   []any // IN list on first column (alternative to eqVals)
	estRows  float64
	hasEst   bool
}

func (p *indexPlan) describe(table string) string {
	var sb strings.Builder
	sb.WriteString("index " + p.idx.Name + " on " + table + " (")
	parts := []string{}
	for i, c := range p.eqCols {
		parts = append(parts, fmt.Sprintf("%s=%v", c, p.eqVals[i]))
	}
	if len(p.inVals) > 0 {
		parts = append(parts, fmt.Sprintf("%s IN (%d values)", p.idx.Columns[0], len(p.inVals)))
	}
	if p.rangeCol != "" {
		parts = append(parts, fmt.Sprintf("%s %s %v", p.rangeCol, p.rangeOp, p.rangeVal))
	}
	sb.WriteString(strings.Join(parts, " AND ") + ")")
	if p.hasEst {
		sb.WriteString(fmt.Sprintf(" est_rows=%.0f", p.estRows))
	}
	return sb.String()
}

type conjunct struct {
	col  string
	op   string // = < <= > >= in like
	val  any
	vals []any
}

// collectConjuncts extracts simple column-vs-value predicates from ANDs.
func collectConjuncts(ctx context.Context, expr ast.Expr, schema *Schema, b *binder) []conjunct {
	var out []conjunct
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		switch t := e.(type) {
		case *ast.BinaryExpr:
			if t.Op == lexer.AND {
				walk(t.Left)
				walk(t.Right)
				return
			}
			op := ""
			switch t.Op {
			case lexer.EQ:
				op = "="
			case lexer.LT:
				op = "<"
			case lexer.LTE:
				op = "<="
			case lexer.GT:
				op = ">"
			case lexer.GTE:
				op = ">="
			default:
				return
			}
			if c, ok := conjunctPair(ctx, t.Left, t.Right, op, schema, b); ok {
				out = append(out, c)
				return
			}
			flip := map[string]string{"<": ">", "<=": ">=", ">": "<", ">=": "<=", "=": "="}[op]
			if c, ok := conjunctPair(ctx, t.Right, t.Left, flip, schema, b); ok {
				out = append(out, c)
			}
		case *ast.BetweenExpr:
			if t.Not {
				return
			}
			if c, ok := conjunctPair(ctx, t.Expr, t.Lo, ">=", schema, b); ok {
				out = append(out, c)
			}
			if c, ok := conjunctPair(ctx, t.Expr, t.Hi, "<=", schema, b); ok {
				out = append(out, c)
			}
		case *ast.InExpr:
			if t.Not || t.Subq != nil {
				return
			}
			bare, qualified, isCol := columnRef(t.Expr)
			if !isCol || !schema.hasColumn(bare) {
				return
			}
			if qualified != "" {
				alias := qualified[:len(qualified)-len(bare)-1]
				if !strings.EqualFold(alias, schema.Table) && b != nil && b.scope != nil && !b.scope.hasAlias(alias) {
					return
				}
			}
			var vals []any
			for _, item := range t.List {
				v, err := evalValue(ctx, item, nil, b)
				if err != nil {
					return
				}
				v, _ = unwrapCollated(v)
				if v == nil {
					continue
				}
				vals = append(vals, coerceIndexProbe(schema, bare, v))
			}
			if len(vals) > 0 {
				canon, _ := schema.canonicalColumn(bare)
				out = append(out, conjunct{col: canon, op: "in", vals: vals})
			}
		case *ast.LikeExpr:
			if t.Not || t.Escape != nil {
				return
			}
			bare, _, isCol := columnRef(t.Expr)
			if !isCol || !schema.hasColumn(bare) {
				return
			}
			p, err := evalValue(ctx, t.Pattern, nil, b)
			if err != nil {
				return
			}
			pat, ok := p.(string)
			if !ok {
				return
			}
			prefix := likePrefix(pat)
			if prefix == "" {
				return
			}
			canon, _ := schema.canonicalColumn(bare)
			out = append(out, conjunct{col: canon, op: "like", val: prefix})
		}
	}
	walk(expr)
	return out
}

func likePrefix(pat string) string {
	var sb strings.Builder
	for _, r := range pat {
		if r == '%' || r == '_' {
			break
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func conjunctPair(ctx context.Context, colSide, valSide ast.Expr, op string, schema *Schema, b *binder) (conjunct, bool) {
	bare, qualified, isCol := columnRef(colSide)
	if !isCol || !schema.hasColumn(bare) {
		return conjunct{}, false
	}
	// Same-table column-to-column is not a bucket probe. Qualified refs
	// to another alias (correlation) are values.
	if vb, vq, isRef := columnRef(valSide); isRef && vq == "" && schema.hasColumn(vb) {
		return conjunct{}, false
	}
	if qualified != "" {
		alias := qualified[:len(qualified)-len(bare)-1]
		if b != nil && b.scope != nil && !b.scope.hasAlias(alias) && !strings.EqualFold(alias, schema.Table) {
			return conjunct{}, false
		}
	}
	v, err := evalValue(ctx, valSide, nil, b)
	if err != nil {
		return conjunct{}, false
	}
	v, _ = unwrapCollated(v)
	if v == nil {
		return conjunct{}, false
	}
	canon, _ := schema.canonicalColumn(bare)
	return conjunct{col: canon, op: op, val: coerceIndexProbe(schema, canon, v)}, true
}

// coerceIndexProbe applies column affinity + collation folding so the
// probe bucket matches how values were indexed.
func coerceIndexProbe(schema *Schema, col string, v any) any {
	colDef, ok := schema.column(col)
	if !ok {
		return v
	}
	v = applyAffinity(v, affinityOf(colDef.Type))
	if s, isStr := v.(string); isStr && strings.EqualFold(colDef.Collation, "nocase") {
		v = strings.ToLower(s)
	}
	// Decimal columns index Decimal values; probe with Decimal.
	if (strings.EqualFold(colDef.Type, "DECIMAL") || strings.EqualFold(colDef.Type, "NUMERIC")) && isNumericValue(v) {
		if d, ok := toDecimal(v); ok {
			return d
		}
	}
	return v
}

// planIndex picks the best declared index for WHERE, or nil for scan.
// With ANALYZE stats, an equality index estimated to match >30% of the
// table is skipped in favour of a scan (unless unique).
// disableOuterIndexProbe is a test/benchmark toggle: when set, the
// planner skips declared-index candidate narrowing (full scans), for
// before/after comparisons. Not part of the public API.
var disableOuterIndexProbe int32

func planIndex(ctx context.Context, where ast.Expr, schema *Schema, b *binder) *indexPlan {
	if atomic.LoadInt32(&disableOuterIndexProbe) != 0 {
		return nil
	}
	if where == nil || schema.Version == 0 {
		return nil // legacy tables: scan until migrated (old index encoding)
	}
	conjuncts := collectConjuncts(ctx, where, schema, b)
	if len(conjuncts) == 0 {
		return nil
	}
	byCol := map[string][]conjunct{}
	for _, c := range conjuncts {
		byCol[strings.ToLower(c.col)] = append(byCol[strings.ToLower(c.col)], c)
	}
	var best *indexPlan
	bestScore := -1
	for _, idx := range effectiveIndexes(schema) {
		if len(idx.Exprs) > 0 {
			hasExpr := false
			for _, e := range idx.Exprs {
				if e != "" {
					hasExpr = true
				}
			}
			if hasExpr {
				continue // expression indexes serve uniqueness, not probes (yet)
			}
		}
		plan := &indexPlan{idx: idx}
		score := 0
		for pos, col := range idx.Columns {
			cs := byCol[strings.ToLower(col)]
			matchedEq := false
			for _, c := range cs {
				if c.op == "=" {
					plan.eqVals = append(plan.eqVals, c.val)
					plan.eqCols = append(plan.eqCols, col)
					score += 10
					matchedEq = true
					break
				}
				if c.op == "in" && pos == 0 && len(plan.eqVals) == 0 {
					plan.inVals = c.vals
					score += 8
					matchedEq = true
					break
				}
			}
			if matchedEq {
				if len(plan.inVals) > 0 {
					break
				}
				continue
			}
			// range on this column ends the usable prefix
			for _, c := range cs {
				if c.op == "<" || c.op == "<=" || c.op == ">" || c.op == ">=" || c.op == "like" {
					plan.rangeCol = col
					plan.rangeOp = c.op
					plan.rangeVal = c.val
					score += 5
					break
				}
			}
			break
		}
		if score == 0 {
			continue
		}
		if idx.Unique {
			score += 2
		}
		// Stats-based selectivity for equality.
		if schema.RowCount > 0 && len(plan.eqCols) > 0 {
			est := float64(schema.RowCount)
			for _, col := range plan.eqCols {
				if d, ok := schema.Distinct[col]; ok && d > 0 {
					est /= float64(d)
				}
			}
			plan.estRows = est
			plan.hasEst = true
			if !idx.Unique && est > 0.3*float64(schema.RowCount) {
				continue
			}
		}
		if score > bestScore {
			best, bestScore = plan, score
		}
	}
	return best
}

// planCandidatePKs materializes candidate PKs for a plan.
func planCandidatePKs(ctx context.Context, kv api.KVService, schema *Schema, plan *indexPlan) ([]string, error) {
	if len(plan.inVals) > 0 {
		seen := map[string]bool{}
		var out []string
		for _, v := range plan.inVals {
			pks, err := indexLookupPKs(ctx, kv, schema, plan.idx, []any{v})
			if err != nil {
				return nil, err
			}
			for _, pk := range pks {
				if !seen[pk] {
					seen[pk] = true
					out = append(out, pk)
				}
			}
		}
		incrIndexedLookups()
		return out, nil
	}
	if plan.rangeCol != "" && len(plan.eqVals) == 0 {
		pks, err := rangeLookupPKs(ctx, kv, schema, plan)
		if err == nil {
			incrRangeIndexedLookup()
			addRangeRowsFetched(int64(len(pks)))
		}
		return pks, err
	}
	if plan.rangeCol != "" {
		// equality prefix + range: fetch eq candidates, WHERE re-checks.
		pks, err := indexLookupPKs(ctx, kv, schema, plan.idx, plan.eqVals)
		if err == nil {
			incrIndexedLookups()
		}
		return pks, err
	}
	pks, err := indexLookupPKs(ctx, kv, schema, plan.idx, plan.eqVals)
	if err == nil {
		incrIndexedLookups()
	}
	return pks, err
}

// pkEqualityValue extracts `pk = value` (single-column PK) from WHERE
// conjuncts for point lookup. Value is affinity-coerced.
func pkEqualityValue(ctx context.Context, where ast.Expr, schema *Schema, b *binder) (any, bool) {
	pk, ok := schema.PrimaryKeyColumn()
	if !ok || where == nil {
		return nil, false
	}
	for _, c := range collectConjuncts(ctx, where, schema, b) {
		if c.op == "=" && strings.EqualFold(c.col, pk.Name) {
			return c.val, true
		}
	}
	return nil, false
}

var _ = strconv.Itoa
