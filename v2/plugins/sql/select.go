package sql

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sqlparser/ast"
	"github.com/oarkflow/sqlparser/lexer"

	"github.com/oarkflow/velocity/v2/api"
)

// ---- scope ----

type colInfo struct {
	name      string
	qual      string // source alias
	qkey      string // qual + "." + name, precomputed (hot scan path)
	typeName  string
	collation string
}

type sourceInfo struct {
	alias  string
	cols   []colInfo
	merged map[string]bool // USING/NATURAL merged columns (lower-case)
}

type scope struct {
	sources []sourceInfo
}

func (s *scope) hasAlias(alias string) bool {
	if s == nil {
		return false
	}
	for _, src := range s.sources {
		if strings.EqualFold(src.alias, alias) {
			return true
		}
	}
	return false
}

type lookupStatus int

const (
	lookupMissing lookupStatus = iota
	lookupFound
	lookupAmbiguous
)

func lookupInScopeStatus(s *scope, bare, alias string) (colInfo, lookupStatus) {
	if s == nil {
		return colInfo{}, lookupMissing
	}
	var found *colInfo
	count := 0
	for _, src := range s.sources {
		if alias != "" && !strings.EqualFold(src.alias, alias) {
			continue
		}
		for _, c := range src.cols {
			if strings.EqualFold(c.name, bare) {
				cc := c
				if found == nil {
					found = &cc
				}
				count++
				if src.merged[strings.ToLower(bare)] {
					// merged USING column counts once
					count = 1
				}
			}
		}
	}
	if count == 0 {
		return colInfo{}, lookupMissing
	}
	if count > 1 && alias == "" {
		return *found, lookupAmbiguous
	}
	return *found, lookupFound
}

func lookupInScope(s *scope, bare, alias string) (colInfo, bool) {
	ci, status := lookupInScopeStatus(s, bare, alias)
	return ci, status == lookupFound
}

func (s *scope) allCols() []colInfo {
	var out []colInfo
	if s == nil {
		return out
	}
	for _, src := range s.sources {
		out = append(out, src.cols...)
	}
	return out
}

func tableScope(schema *Schema, alias string) *scope {
	src := sourceInfo{alias: alias}
	for _, c := range schema.Columns {
		src.cols = append(src.cols, colInfo{name: c.Name, qual: alias, qkey: alias + "." + c.Name, typeName: c.Type, collation: c.Collation})
	}
	return &scope{sources: []sourceInfo{src}}
}

func scopeFromCols(alias string, cols []api.SQLColumnDef) *scope {
	src := sourceInfo{alias: alias}
	for _, c := range cols {
		src.cols = append(src.cols, colInfo{name: c.Name, qual: alias, qkey: alias + "." + c.Name, typeName: c.Type})
	}
	return &scope{sources: []sourceInfo{src}}
}

func mergeScopes(a, b *scope) *scope {
	out := &scope{}
	if a != nil {
		out.sources = append(out.sources, a.sources...)
	}
	if b != nil {
		out.sources = append(out.sources, b.sources...)
	}
	return out
}

// qualifyRow builds alias.col keys plus bare keys (first source wins for
// bare, so LEFT JOIN padding never destroys left values).
func qualifyRow(row api.Row, alias string, cols []colInfo) api.Row {
	out := make(api.Row, len(row)*2)
	for _, c := range cols {
		v := row[c.name]
		qk := c.qkey
		if qk == "" {
			qk = alias + "." + c.name
		}
		out[qk] = v
		if _, exists := out[c.name]; !exists {
			out[c.name] = v
		}
	}
	// preserve any extra keys
	for k, v := range row {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out
}

func mergeRowMaps(l, r api.Row) api.Row {
	out := make(api.Row, len(l)+len(r))
	for k, v := range l {
		out[k] = v
	}
	for k, v := range r {
		if strings.Contains(k, ".") {
			out[k] = v
		} else if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	return out
}

// ---- CTEs ----

type cteSource struct {
	cols []string
	vals [][]any
}

func (c *cteSource) rows(alias string) ([]api.Row, *scope) {
	cols := make([]api.SQLColumnDef, len(c.cols))
	for i, name := range c.cols {
		cols[i] = api.SQLColumnDef{Name: name}
	}
	sc := scopeFromCols(alias, cols)
	rows := make([]api.Row, len(c.vals))
	for i, vals := range c.vals {
		row := api.Row{}
		for j, name := range c.cols {
			row[name] = vals[j]
		}
		rows[i] = qualifyRow(row, alias, sc.sources[0].cols)
	}
	return rows, sc
}

// ---- FROM resolution ----

func resolveFrom(ctx context.Context, kv api.KVService, ref ast.TableRef, outerRow api.Row, outerScope *scope) ([]api.Row, *scope, error) {
	return resolveFromConstraints(ctx, kv, ref, outerRow, outerScope, nil)
}

func resolveFromConstraints(ctx context.Context, kv api.KVService, ref ast.TableRef, outerRow api.Row, outerScope *scope, constraints []api.SQLConstraint) ([]api.Row, *scope, error) {
	sess := sessFrom(ctx)
	switch t := ref.(type) {
	case *ast.SimpleTable:
		name := qualifiedName(t.Name)
		alias := name
		if t.Alias != nil {
			alias = t.Alias.Unquoted
		}
		if t.Lateral && outerRow == nil {
			return nil, nil, fmt.Errorf("sql: LATERAL references to preceding FROM items are not supported")
		}
		// CTE?
		if sess != nil {
			if cte, ok := sess.ctes[strings.ToLower(name)]; ok {
				rows, sc := cte.rows(alias)
				return rows, sc, nil
			}
			// table function placeholder?
			if sess.prep != nil {
				if call, ok := sess.prep.tableFuncs[name]; ok {
					return evalTableFunc(ctx, call, alias)
				}
			}
			// virtual table?
			if sess.eng != nil {
				if vt, ok := sess.eng.virtualTable(name); ok {
					return evalVirtualTable(ctx, vt, name, alias, constraints)
				}
			}
		}
		schema, err := loadSchema(ctx, kv, name)
		if err != nil {
			return nil, nil, err
		}
		if sess != nil && sess.eng != nil {
			if err := sess.eng.authorize(ctx, "select", name, ""); err != nil {
				return nil, nil, err
			}
		}
		if schema.ViewSQL != "" {
			return evalView(ctx, kv, schema, alias, outerRow, outerScope)
		}
		sc := tableScope(schema, alias)
		var rows []api.Row
		err = scanTableRows(ctx, kv, schema, func(_ string, row api.Row) (bool, error) {
			rows = append(rows, qualifyRow(fillRowDefaults(schema, row), alias, sc.sources[0].cols))
			return true, nil
		})
		if err != nil {
			return nil, nil, err
		}
		return rows, sc, nil
	case *ast.SubqueryTable:
		rs, err := selectResultOuter(ctx, kv, t.Subq, outerRow, outerScope)
		if err != nil {
			return nil, nil, err
		}
		alias := ""
		if t.Alias != nil {
			alias = t.Alias.Unquoted
		}
		cols := rs.cols
		if len(t.Columns) > 0 {
			if len(t.Columns) != len(cols) {
				return nil, nil, fmt.Errorf("sql: subquery alias has %d column names for %d columns", len(t.Columns), len(cols))
			}
			cols = make([]string, len(t.Columns))
			for i, c := range t.Columns {
				cols[i] = c.Unquoted
			}
		}
		cte := &cteSource{cols: cols, vals: rs.vals}
		rows, sc := cte.rows(alias)
		return rows, sc, nil
	case *ast.ValuesTable:
		alias := ""
		if t.Alias != nil {
			alias = t.Alias.Unquoted
		}
		b := &binder{sess: sess, outerRow: outerRow, outerScope: outerScope}
		var vals [][]any
		width := 0
		for _, exprs := range t.Rows {
			if width == 0 {
				width = len(exprs)
			} else if len(exprs) != width {
				return nil, nil, fmt.Errorf("sql: VALUES rows have inconsistent widths")
			}
			row := make([]any, len(exprs))
			for i, e := range exprs {
				v, err := evalValue(ctx, e, outerRow, b)
				if err != nil {
					return nil, nil, err
				}
				v, _ = unwrapCollated(v)
				row[i] = v
			}
			vals = append(vals, row)
		}
		cols := make([]string, width)
		for i := range cols {
			cols[i] = fmt.Sprintf("column%d", i+1)
		}
		if len(t.Columns) > 0 {
			if len(t.Columns) != width {
				return nil, nil, fmt.Errorf("sql: VALUES alias has %d column names for %d columns", len(t.Columns), width)
			}
			for i, c := range t.Columns {
				cols[i] = c.Unquoted
			}
		}
		cte := &cteSource{cols: cols, vals: vals}
		rows, sc := cte.rows(alias)
		return rows, sc, nil
	case *ast.JoinTable:
		return resolveJoin(ctx, kv, t, outerRow, outerScope)
	default:
		return nil, nil, fmt.Errorf("sql: unsupported FROM element %T", ref)
	}
}

func evalView(ctx context.Context, kv api.KVService, schema *Schema, alias string, outerRow api.Row, outerScope *scope) ([]api.Row, *scope, error) {
	sess := sessFrom(ctx)
	if sess != nil {
		if sess.depth > 32 {
			return nil, nil, fmt.Errorf("sql: view expansion too deep (cycle?)")
		}
		sess.depth++
		defer func() { sess.depth-- }()
	}
	p, stmt, err := checkoutParser(schema.ViewSQL)
	if err != nil {
		return nil, nil, err
	}
	defer releaseParser(p)
	sel, ok := stmt.(*ast.SelectStmt)
	if !ok {
		return nil, nil, fmt.Errorf("sql: view %q is not a SELECT", schema.Table)
	}
	rs, err := selectResultOuter(ctx, kv, sel, outerRow, outerScope)
	if err != nil {
		return nil, nil, err
	}
	cte := &cteSource{cols: rs.cols, vals: rs.vals}
	rows, sc := cte.rows(alias)
	return rows, sc, nil
}

func evalVirtualTable(ctx context.Context, vt api.SQLVirtualTable, name, alias string, constraints []api.SQLConstraint) ([]api.Row, *scope, error) {
	cols := vt.Columns()
	sc := scopeFromCols(alias, cols)
	vals, err := vt.Scan(ctx, constraints)
	if err != nil {
		return nil, nil, err
	}
	rows := make([]api.Row, len(vals))
	for i, v := range vals {
		if len(v) != len(cols) {
			return nil, nil, fmt.Errorf("sql: virtual table %q returned %d values for %d columns", name, len(v), len(cols))
		}
		row := api.Row{}
		for j, c := range cols {
			nv, err := normalizeArg(v[j])
			if err != nil {
				return nil, nil, err
			}
			// apply declared-type coercion when a type is given
			if c.Type != "" && nv != nil {
				cv, err := coerceForColumn(Column{Name: c.Name, Type: c.Type}, nv)
				if err == nil {
					nv = cv
				}
			}
			row[c.Name] = nv
		}
		rows[i] = qualifyRow(row, alias, sc.sources[0].cols)
	}
	return rows, sc, nil
}

func evalTableFunc(ctx context.Context, call *tableFuncCall, alias string) ([]api.Row, *scope, error) {
	sess := sessFrom(ctx)
	if sess == nil || sess.eng == nil {
		return nil, nil, fmt.Errorf("sql: table function %s requires an engine session", call.name)
	}
	fn, ok := sess.eng.tableFunc(call.name)
	if !ok {
		return nil, nil, fmt.Errorf("sql: no such table function: %s", call.name)
	}
	// Evaluate argument expressions; $N placeholders bind positionally.
	args := make([]any, len(call.argSQL))
	for i, argSQL := range call.argSQL {
		p, stmt, err := checkoutParser("SELECT " + argSQL)
		if err != nil {
			return nil, nil, err
		}
		sel := stmt.(*ast.SelectStmt)
		expr := sel.Columns[0].Expr
		// bind $N params in this arg from session positional args
		params, _, _ := collectParams(sel)
		sub := *sess
		sub.paramVals = map[*ast.Param]any{}
		var positional []any
		for _, a := range sess.args {
			if _, isNamed := a.(api.NamedArg); !isNamed {
				if _, isMap := a.(map[string]any); !isMap {
					positional = append(positional, a)
				}
			}
		}
		for _, param := range params {
			raw := string(param.Raw)
			if !strings.HasPrefix(raw, "$") {
				releaseParser(p)
				return nil, nil, fmt.Errorf("sql: unsupported placeholder %q in table function", raw)
			}
			n, _ := strconv.Atoi(raw[1:])
			if n < 1 || n > len(positional) {
				releaseParser(p)
				return nil, nil, fmt.Errorf("sql: placeholder $%d has no argument", n)
			}
			nv, err := normalizeArg(positional[n-1])
			if err != nil {
				releaseParser(p)
				return nil, nil, err
			}
			sub.paramVals[param] = nv
		}
		b := &binder{sess: &sub}
		v, err := evalValue(ctx, expr, nil, b)
		releaseParser(p)
		if err != nil {
			return nil, nil, err
		}
		v, _ = unwrapCollated(v)
		args[i] = v
	}
	cols, vals, err := fn(ctx, args)
	if err != nil {
		return nil, nil, err
	}
	if len(call.columns) > 0 {
		if len(call.columns) != len(cols) {
			return nil, nil, fmt.Errorf("sql: table function %s alias has %d column names for %d columns", call.name, len(call.columns), len(cols))
		}
		cols = call.columns
	}
	if alias == "" {
		alias = call.name
	}
	cte := &cteSource{cols: cols, vals: vals}
	rows, sc := cte.rows(alias)
	return rows, sc, nil
}

// resolveJoin implements INNER/LEFT/RIGHT/FULL/CROSS/NATURAL joins.
func resolveJoin(ctx context.Context, kv api.KVService, t *ast.JoinTable, outerRow api.Row, outerScope *scope) ([]api.Row, *scope, error) {
	left, leftScope, err := resolveFrom(ctx, kv, t.Left, outerRow, outerScope)
	if err != nil {
		return nil, nil, err
	}
	right, rightScope, err := resolveFrom(ctx, kv, t.Right, outerRow, outerScope)
	if err != nil {
		return nil, nil, err
	}
	sc := mergeScopes(leftScope, rightScope)
	sess := sessFrom(ctx)
	b := &binder{sess: sess, scope: sc, outerRow: outerRow, outerScope: outerScope}

	// USING / NATURAL merged columns
	var usingCols []string
	for _, u := range t.Using {
		usingCols = append(usingCols, u.Unquoted)
	}
	if t.Kind == ast.NaturalJoin {
		rightNames := map[string]bool{}
		for _, c := range rightScope.allCols() {
			rightNames[strings.ToLower(c.name)] = true
		}
		for _, c := range leftScope.allCols() {
			if rightNames[strings.ToLower(c.name)] {
				usingCols = append(usingCols, c.name)
			}
		}
	}
	if len(usingCols) > 0 {
		merged := map[string]bool{}
		for _, c := range usingCols {
			merged[strings.ToLower(c)] = true
			if _, ok := lookupInScope(leftScope, c, ""); !ok {
				return nil, nil, fmt.Errorf("sql: USING column %q not in left table", c)
			}
			if _, ok := lookupInScope(rightScope, c, ""); !ok {
				return nil, nil, fmt.Errorf("sql: USING column %q not in right table", c)
			}
		}
		for i := range sc.sources {
			if sc.sources[i].merged == nil {
				sc.sources[i].merged = map[string]bool{}
			}
			for k := range merged {
				sc.sources[i].merged[k] = true
			}
		}
	}
	if t.On != nil {
		if err := validateExprColumns(ctx, t.On, b, false); err != nil {
			return nil, nil, err
		}
	}
	nullRow := func(sc *scope) api.Row {
		row := api.Row{}
		for _, src := range sc.sources {
			for _, c := range src.cols {
				row[src.alias+"."+c.name] = nil
				if _, exists := row[c.name]; !exists {
					row[c.name] = nil
				}
			}
		}
		return row
	}
	leftNull := nullRow(leftScope)
	rightNull := nullRow(rightScope)

	match := func(l, r api.Row) (bool, error) {
		if len(usingCols) > 0 {
			for _, c := range usingCols {
				lv := bareValue(l, leftScope, c)
				rv := bareValue(r, rightScope, c)
				if lv == nil || rv == nil || !valuesEqual(lv, rv) {
					return false, nil // NULL never matches, even NULL=NULL
				}
			}
			return true, nil
		}
		if t.On == nil {
			return true, nil // CROSS / comma
		}
		combined := mergeRowMaps(l, r)
		val, known, err := evalBool(ctx, t.On, combined, b)
		return known && val, err
	}

	// Hash join fast path: single equality between left and right cols.
	if t.On != nil && len(usingCols) == 0 && (t.Kind == ast.InnerJoin || t.Kind == ast.LeftJoin || t.Kind == ast.RightJoin || t.Kind == ast.FullJoin) {
		if lk, rk, ok := equalityJoinKeys(t.On, leftScope, rightScope); ok {
			rows, _, err := hashJoin(ctx, left, right, lk, rk, leftNull, rightNull, t.Kind)
			return rows, sc, err
		}
	}

	var out []api.Row
	rightMatched := make([]bool, len(right))
	for _, l := range left {
		matched := false
		for j, r := range right {
			ok, err := match(l, r)
			if err != nil {
				return nil, nil, err
			}
			if ok {
				matched = true
				rightMatched[j] = true
				out = append(out, mergeRowMaps(l, r))
			}
		}
		if !matched && (t.Kind == ast.LeftJoin || t.Kind == ast.FullJoin) {
			out = append(out, mergeRowMaps(l, rightNull))
		}
	}
	if t.Kind == ast.RightJoin || t.Kind == ast.FullJoin {
		for j, r := range right {
			if !rightMatched[j] {
				out = append(out, mergeRowMaps(leftNull, r))
			}
		}
	}
	return out, sc, nil
}

func bareValue(row api.Row, sc *scope, col string) any {
	if ci, ok := lookupInScope(sc, col, ""); ok {
		if v, present := lookupRowKey(row, ci.qual, col); present {
			return v
		}
	}
	return row[col]
}

// equalityJoinKeys finds `lcol = rcol` ON shape, returning qualified keys.
func equalityJoinKeys(on ast.Expr, leftScope, rightScope *scope) (string, string, bool) {
	be, ok := on.(*ast.BinaryExpr)
	if !ok || be.Op != lexer.EQ {
		return "", "", false
	}
	keyOf := func(expr ast.Expr, sc *scope) (string, bool) {
		bare, qualified, isCol := columnRef(expr)
		if !isCol {
			return "", false
		}
		alias := ""
		if qualified != "" {
			alias = qualified[:len(qualified)-len(bare)-1]
		}
		ci, status := lookupInScopeStatus(sc, bare, alias)
		if status != lookupFound {
			return "", false
		}
		return ci.qual + "." + ci.name, true
	}
	if lk, ok1 := keyOf(be.Left, leftScope); ok1 {
		if rk, ok2 := keyOf(be.Right, rightScope); ok2 {
			return lk, rk, true
		}
	}
	if lk, ok1 := keyOf(be.Right, leftScope); ok1 {
		if rk, ok2 := keyOf(be.Left, rightScope); ok2 {
			return lk, rk, true
		}
	}
	return "", "", false
}

func hashJoin(ctx context.Context, left, right []api.Row, lk, rk string, leftNull, rightNull api.Row, kind ast.JoinKind) ([]api.Row, *scope, error) {
	buckets := map[string][]int{}
	for j, r := range right {
		v := r[rk]
		if v == nil {
			continue // NULL keys never match
		}
		k := valueKey(v)
		buckets[k] = append(buckets[k], j)
	}
	var out []api.Row
	rightMatched := make([]bool, len(right))
	for _, l := range left {
		v := l[lk]
		matched := false
		if v != nil {
			for _, j := range buckets[valueKey(v)] {
				// valueKey equality is exact typed equality; also require
				// valuesEqual to guard hash-key collisions across classes
				if !valuesEqual(v, right[j][rk]) {
					continue
				}
				matched = true
				rightMatched[j] = true
				out = append(out, mergeRowMaps(l, right[j]))
			}
		}
		if !matched && (kind == ast.LeftJoin || kind == ast.FullJoin) {
			out = append(out, mergeRowMaps(l, rightNull))
		}
	}
	if kind == ast.RightJoin || kind == ast.FullJoin {
		for j, r := range right {
			if !rightMatched[j] {
				out = append(out, mergeRowMaps(leftNull, r))
			}
		}
	}
	// scope is rebuilt by caller? No — return nil scope marker; caller
	// (resolveJoin) already has sc. This helper is only called from
	// there, which substitutes its scope.
	return out, nil, nil
}

// ---- SELECT pipeline ----

func selectResult(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, outerRow api.Row) (*resultSet, error) {
	return selectResultOuter(ctx, kv, stmt, outerRow, nil)
}

func selectRows(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, outerRow api.Row) ([]api.Row, error) {
	rs, err := selectResult(ctx, kv, stmt, outerRow)
	if err != nil {
		return nil, err
	}
	return rs.rows(), nil
}

func selectResultOuter(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, outerRow api.Row, outerScope *scope) (*resultSet, error) {
	if stmt.Lock != nil {
		return nil, fmt.Errorf("sql: SELECT ... FOR UPDATE/SHARE is not supported (no row locking); use a transaction")
	}
	// CTE definitions
	if stmt.With != nil {
		restore, err := defineCTEs(ctx, kv, stmt.With, outerRow, outerScope)
		if err != nil {
			return nil, err
		}
		defer restore()
	}
	if stmt.SetOp != nil {
		return evalSetOp(ctx, kv, stmt, outerRow, outerScope)
	}
	return coreSelect(ctx, kv, stmt, outerRow, outerScope)
}

func defineCTEs(ctx context.Context, kv api.KVService, with *ast.WithClause, outerRow api.Row, outerScope *scope) (func(), error) {
	sess := sessFrom(ctx)
	if sess == nil {
		return nil, fmt.Errorf("sql: CTE requires an engine session")
	}
	var added []string
	restore := func() {
		for _, name := range added {
			delete(sess.ctes, name)
		}
	}
	for _, cte := range with.CTEs {
		name := strings.ToLower(cte.Name.Unquoted)
		var rs *resultSet
		var err error
		if with.Recursive {
			rs, err = evalRecursiveCTE(ctx, kv, cte, outerRow, outerScope)
		} else {
			rs, err = selectResultOuter(ctx, kv, cte.Subq, outerRow, outerScope)
		}
		if err != nil {
			restore()
			return nil, err
		}
		cols := rs.cols
		if len(cte.Columns) > 0 {
			if len(cte.Columns) != len(cols) {
				restore()
				return nil, fmt.Errorf("sql: CTE %q has %d column names for %d columns", cte.Name.Unquoted, len(cte.Columns), len(cols))
			}
			cols = make([]string, len(cte.Columns))
			for i, c := range cte.Columns {
				cols[i] = c.Unquoted
			}
		}
		sess.ctes[name] = &cteSource{cols: cols, vals: rs.vals}
		added = append(added, name)
	}
	return restore, nil
}

func evalRecursiveCTE(ctx context.Context, kv api.KVService, cte ast.CTE, outerRow api.Row, outerScope *scope) (*resultSet, error) {
	sess := sessFrom(ctx)
	name := strings.ToLower(cte.Name.Unquoted)
	sub := cte.Subq
	if sub.SetOp == nil {
		// Not actually recursive shape; evaluate normally.
		return selectResultOuter(ctx, kv, sub, outerRow, outerScope)
	}
	anchorStmt := *sub
	anchorStmt.SetOp = nil
	anchor, err := selectResultOuter(ctx, kv, &anchorStmt, outerRow, outerScope)
	if err != nil {
		return nil, err
	}
	cols := anchor.cols
	if len(cte.Columns) > 0 {
		cols = make([]string, len(cte.Columns))
		for i, c := range cte.Columns {
			cols[i] = c.Unquoted
		}
	}
	all := append([][]any{}, anchor.vals...)
	working := anchor.vals
	seen := map[string]bool{}
	if !sub.SetOp.All {
		for _, v := range all {
			seen[rowKeyOf(v)] = true
		}
	}
	recursiveStmt := sub.SetOp.Right
	for iter := 0; iter < 10000; iter++ {
		if len(working) == 0 {
			break
		}
		sess.ctes[name] = &cteSource{cols: cols, vals: working}
		next, err := selectResultOuter(ctx, kv, recursiveStmt, outerRow, outerScope)
		delete(sess.ctes, name)
		if err != nil {
			return nil, err
		}
		if len(next.cols) != len(cols) {
			return nil, fmt.Errorf("sql: recursive CTE %q arity mismatch", cte.Name.Unquoted)
		}
		var newWorking [][]any
		for _, v := range next.vals {
			if !sub.SetOp.All {
				k := rowKeyOf(v)
				if seen[k] {
					continue
				}
				seen[k] = true
			}
			all = append(all, v)
			newWorking = append(newWorking, v)
			if len(all) > 1000000 {
				return nil, fmt.Errorf("sql: recursive CTE %q exceeded row limit", cte.Name.Unquoted)
			}
		}
		working = newWorking
	}
	return &resultSet{cols: cols, vals: all}, nil
}

func evalSetOp(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, outerRow api.Row, outerScope *scope) (*resultSet, error) {
	// Left core without set op; right core with ORDER BY/LIMIT stripped
	// (they bind to the whole set operation in SQL).
	leftStmt := *stmt
	leftStmt.SetOp = nil
	leftStmt.With = nil // already defined
	left, err := coreSelect(ctx, kv, &leftStmt, outerRow, outerScope)
	if err != nil {
		return nil, err
	}
	rightStmt := *stmt.SetOp.Right
	orderBy := rightStmt.OrderBy
	limit := rightStmt.Limit
	// Also honour order/limit written on the left stmt itself (parser
	// variants); they likewise apply to the combined result.
	if len(orderBy) == 0 {
		orderBy = stmt.OrderBy
	}
	if limit == nil {
		limit = stmt.Limit
	}
	rightStmt.OrderBy = nil
	rightStmt.Limit = nil
	right, err := selectResultOuter(ctx, kv, &rightStmt, outerRow, outerScope)
	if err != nil {
		return nil, err
	}
	if len(left.cols) != len(right.cols) {
		return nil, fmt.Errorf("sql: set operation arity mismatch: %d columns vs %d", len(left.cols), len(right.cols))
	}
	var vals [][]any
	switch stmt.SetOp.Op {
	case ast.Union:
		vals = append(vals, left.vals...)
		vals = append(vals, right.vals...)
		if !stmt.SetOp.All {
			vals = dedupVals(vals)
		}
	case ast.Intersect:
		vals = intersectVals(left.vals, right.vals, stmt.SetOp.All)
	case ast.Except:
		vals = exceptVals(left.vals, right.vals, stmt.SetOp.All)
	default:
		return nil, fmt.Errorf("sql: unsupported set operation")
	}
	rs := &resultSet{cols: left.cols, vals: vals}
	// ORDER BY / LIMIT over output columns (ordinal or name).
	if len(orderBy) > 0 {
		sess := sessFrom(ctx)
		b := &binder{sess: sess}
		rows := rs.rows()
		// Build a scope of output columns for validation/eval.
		cols := make([]api.SQLColumnDef, len(rs.cols))
		for i, c := range rs.cols {
			cols[i] = api.SQLColumnDef{Name: c}
		}
		sc := scopeFromCols("", cols)
		// qualified keys ""+"." won't match; use bare rows directly.
		_ = sc
		type decorated struct {
			vals  []any
			keys  []any
			colls []string
		}
		decoratedRows := make([]decorated, len(rs.vals))
		for i, v := range rs.vals {
			keys := make([]any, len(orderBy))
			colls := make([]string, len(orderBy))
			for j, item := range orderBy {
				key, coll, err := orderKeyValue(ctx, item.Expr, rows[i], b, rs.cols, v)
				if err != nil {
					return nil, err
				}
				keys[j], colls[j] = key, coll
			}
			decoratedRows[i] = decorated{vals: v, keys: keys, colls: colls}
		}
		sort.SliceStable(decoratedRows, func(i, j int) bool {
			return compareOrderKeys(decoratedRows[i].keys, decoratedRows[i].colls, decoratedRows[j].keys, decoratedRows[j].colls, orderBy, sess) < 0
		})
		rs.vals = make([][]any, len(decoratedRows))
		for i, d := range decoratedRows {
			rs.vals[i] = d.vals
		}
	}
	if limit != nil {
		sess := sessFrom(ctx)
		b := &binder{sess: sess}
		rs.vals, err = applyLimitVals(rs.vals, limit, ctx, b)
		if err != nil {
			return nil, err
		}
	}
	return rs, nil
}

func dedupVals(vals [][]any) [][]any {
	seen := map[string]bool{}
	out := vals[:0]
	// copy to avoid mutating caller's backing in surprising ways: vals is
	// freshly built by evalSetOp/coreSelect, safe.
	result := make([][]any, 0, len(vals))
	for _, v := range vals {
		k := rowKeyOf(v)
		if seen[k] {
			continue
		}
		seen[k] = true
		result = append(result, v)
	}
	_ = out
	return result
}

func intersectVals(left, right [][]any, all bool) [][]any {
	counts := map[string]int{}
	for _, v := range right {
		counts[rowKeyOf(v)]++
	}
	var out [][]any
	seen := map[string]bool{}
	for _, v := range left {
		k := rowKeyOf(v)
		if counts[k] == 0 {
			continue
		}
		if all {
			counts[k]--
			out = append(out, v)
		} else if !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	return out
}

func exceptVals(left, right [][]any, all bool) [][]any {
	counts := map[string]int{}
	for _, v := range right {
		counts[rowKeyOf(v)]++
	}
	var out [][]any
	seen := map[string]bool{}
	for _, v := range left {
		k := rowKeyOf(v)
		if all {
			if counts[k] > 0 {
				counts[k]--
				continue
			}
			out = append(out, v)
		} else {
			if counts[k] > 0 || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, v)
		}
	}
	return out
}

// coreSelect executes one SELECT core (no set op, CTEs already defined).
func coreSelect(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, outerRow api.Row, outerScope *scope) (*resultSet, error) {
	sess := sessFrom(ctx)
	if len(stmt.Windows) > 0 {
		// Named windows are resolved during window computation.
	}
	// FROM
	var rows []api.Row
	var sc *scope
	var err error
	streamLimit := int64(-1)
	if len(stmt.From) == 0 {
		rows = []api.Row{{}}
		sc = &scope{}
	} else if len(stmt.From) == 1 {
		rows, sc, streamLimit, err = resolveSingleFrom(ctx, kv, stmt, outerRow, outerScope)
		if err != nil {
			return nil, err
		}
	} else {
		// Comma join = cross join chain.
		var ref ast.TableRef = stmt.From[0]
		for _, next := range stmt.From[1:] {
			ref = &ast.JoinTable{Left: ref, Right: next, Kind: ast.CrossJoin}
		}
		rows, sc, err = resolveFrom(ctx, kv, ref, outerRow, outerScope)
		if err != nil {
			return nil, err
		}
	}
	_ = streamLimit

	aliases := map[string]ast.Expr{}
	for _, c := range stmt.Columns {
		if c.Alias != nil && !c.Star {
			aliases[strings.ToLower(c.Alias.Unquoted)] = c.Expr
		}
	}
	b := &binder{sess: sess, scope: sc, outerRow: outerRow, outerScope: outerScope, aliases: aliases}

	// Validate expressions up front (unknown columns error even on
	// empty tables).
	hasAgg := false
	hasWindow := false
	for _, c := range stmt.Columns {
		if c.Star {
			continue
		}
		if exprContainsAggregate(c.Expr, sessEng(sess)) {
			hasAgg = true
		}
		if exprContainsWindow(c.Expr) {
			hasWindow = true
		}
	}
	if stmt.Having != nil && exprContainsAggregate(stmt.Having, sessEng(sess)) {
		hasAgg = true
	}
	grouped := len(stmt.GroupBy) > 0 || hasAgg || stmt.Having != nil
	if stmt.Where != nil {
		if err := validateExprColumns(ctx, stmt.Where, b, false); err != nil {
			return nil, err
		}
	}
	for _, c := range stmt.Columns {
		if c.Star {
			if c.Qualifier != nil {
				qual := qualifiedName(c.Qualifier)
				// qualifier may be "alias.*" parsed as parts [alias, *]
				if len(c.Qualifier.Parts) >= 2 {
					qual = c.Qualifier.Parts[len(c.Qualifier.Parts)-2].Unquoted
				}
				if !sc.hasAlias(qual) {
					return nil, fmt.Errorf("sql: no such table/alias in SELECT *: %s", qual)
				}
			}
			continue
		}
		if err := validateExprColumns(ctx, c.Expr, b, grouped || hasWindow); err != nil {
			return nil, err
		}
	}
	for _, g := range stmt.GroupBy {
		if isOrdinal(g) {
			continue
		}
		if err := validateExprColumns(ctx, g, b, false); err != nil {
			return nil, err
		}
	}
	if stmt.Having != nil {
		if err := validateExprColumns(ctx, stmt.Having, b, true); err != nil {
			return nil, err
		}
	}
	for _, o := range stmt.OrderBy {
		if isOrdinal(o.Expr) {
			continue
		}
		// ORDER BY may reference output aliases / columns; validate with
		// aliases available, aggregates allowed when grouped.
		if err := validateExprColumns(ctx, o.Expr, b, grouped); err != nil {
			// Maybe it references an output column name not in scope.
			if bare, qualified, isCol := columnRef(o.Expr); isCol && qualified == "" {
				if _, isAlias := aliases[strings.ToLower(bare)]; isAlias {
					continue
				}
			}
			return nil, err
		}
	}

	// WHERE filter (skip if streaming path already filtered+limited:
	// resolveSingleFrom returns pre-filtered rows flagged by streamLimit>=0
	// only when it applied WHERE+LIMIT; then stmt.Where must not re-run
	// with... re-running is harmless (idempotent) but LIMIT below would
	// double-apply offset. Handle via flag.)
	preFiltered := streamLimit >= 0
	var filtered []api.Row
	if preFiltered {
		filtered = rows
	} else {
		for _, row := range rows {
			if stmt.Where != nil {
				val, known, err := evalBool(ctx, stmt.Where, row, b)
				if err != nil {
					return nil, err
				}
				if !known || !val {
					continue
				}
			}
			filtered = append(filtered, row)
		}
	}

	// GROUP BY / aggregate / HAVING
	var work []workRow
	if grouped {
		groups, err := groupRows(ctx, stmt, filtered, b)
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			if stmt.Having != nil {
				gb := *b
				gb.agg = &aggContext{rows: g.rows, base: b}
				val, known, err := evalBool(ctx, stmt.Having, g.rep, &gb)
				if err != nil {
					return nil, err
				}
				if !known || !val {
					continue
				}
			}
			work = append(work, workRow{row: g.rep, group: g.rows})
		}
		// Strict bare-column check.
		if err := validateGroupedProjection(stmt, b); err != nil {
			return nil, err
		}
	} else {
		for _, row := range filtered {
			work = append(work, workRow{row: row})
		}
	}

	// Window functions over work rows.
	var windowVals []map[*ast.FuncCall]any
	if hasWindow {
		windowVals, err = computeWindows(ctx, stmt, work, b)
		if err != nil {
			return nil, err
		}
	}

	// Projection (ordered cols + vals), keeping work row for ORDER BY.
	outCols, err := projectionCols(stmt, sc)
	if err != nil {
		return nil, err
	}
	var projected []projRow
	for i, w := range work {
		pb := *b
		if grouped {
			pb.agg = &aggContext{rows: w.group, base: b}
		}
		if windowVals != nil {
			pb.windowVals = windowVals[i]
		}
		vals, err := projectRow(ctx, stmt, sc, w.row, &pb)
		if err != nil {
			return nil, err
		}
		projected = append(projected, projRow{vals: vals, row: w.row, group: w.group, idx: i})
	}

	// DISTINCT / DISTINCT ON (after ORDER BY for DISTINCT ON semantics:
	// sort first, then keep first per key).
	if len(stmt.DistinctOn) > 0 {
		// sort by ORDER BY first
		if len(stmt.OrderBy) > 0 {
			if err := sortProjected(ctx, stmt, projected, b, outCols); err != nil {
				return nil, err
			}
		}
		seen := map[string]bool{}
		var kept []projRow
		for _, p := range projected {
			keys := make([]any, len(stmt.DistinctOn))
			for j, e := range stmt.DistinctOn {
				v, err := evalValue(ctx, e, p.row, b)
				if err != nil {
					return nil, err
				}
				v, _ = unwrapCollated(v)
				keys[j] = v
			}
			k := rowKeyOf(keys)
			if seen[k] {
				continue
			}
			seen[k] = true
			kept = append(kept, p)
		}
		projected = kept
	} else if stmt.Distinct {
		seen := map[string]bool{}
		var kept []projRow
		for _, p := range projected {
			k := rowKeyOf(p.vals)
			if seen[k] {
				continue
			}
			seen[k] = true
			kept = append(kept, p)
		}
		projected = kept
	}

	// ORDER BY (unless DISTINCT ON already sorted; sorting again is stable)
	if len(stmt.OrderBy) > 0 {
		// Top-k when LIMIT present and no DISTINCT (distinct already done).
		limitN := int64(-1)
		if stmt.Limit != nil && stmt.Limit.Count != nil {
			if v, err := valueFromExpr(ctx, stmt.Limit.Count, b); err == nil {
				if n, ok := toInt64(arithOperand(v)); ok && n >= 0 {
					offset := int64(0)
					if stmt.Limit.Offset != nil {
						if ov, err := valueFromExpr(ctx, stmt.Limit.Offset, b); err == nil {
							offset, _ = toInt64(arithOperand(ov))
						}
					}
					limitN = n + offset
				}
			}
		}
		if limitN > 0 && int64(len(projected)) > limitN*4 && limitN < 100000 {
			projected, err = topKProjected(ctx, stmt, projected, b, outCols, int(limitN))
			if err != nil {
				return nil, err
			}
		} else {
			if err := sortProjected(ctx, stmt, projected, b, outCols); err != nil {
				return nil, err
			}
		}
	}

	vals := make([][]any, len(projected))
	for i, p := range projected {
		vals[i] = p.vals
	}
	if stmt.Limit != nil && !preFiltered {
		vals, err = applyLimitVals(vals, stmt.Limit, ctx, b)
		if err != nil {
			return nil, err
		}
	}
	if sess != nil {
		for range vals {
			if err := sess.countRow(); err != nil {
				return nil, err
			}
		}
	}
	return &resultSet{cols: outCols, vals: vals}, nil
}

func sessEng(sess *session) *Engine {
	if sess == nil {
		return nil
	}
	return sess.eng
}

func isOrdinal(e ast.Expr) bool {
	lit, ok := e.(*ast.Literal)
	if !ok || lit.Kind != lexer.INT {
		return false
	}
	n, err := strconv.ParseInt(string(lit.Raw), 10, 64)
	return err == nil && n >= 1
}

func ordinalValue(e ast.Expr) int {
	lit := e.(*ast.Literal)
	n, _ := strconv.ParseInt(string(lit.Raw), 10, 64)
	return int(n)
}

// resolveSingleFrom handles the single-FROM-element case with planner
// optimizations for real tables: PK point lookup, declared-index
// candidates, and LIMIT pushdown streaming scan. Returns streamLimit>=0
// when WHERE+LIMIT were already applied during the scan.
func resolveSingleFrom(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, outerRow api.Row, outerScope *scope) ([]api.Row, *scope, int64, error) {
	sess := sessFrom(ctx)
	simple, isSimple := stmt.From[0].(*ast.SimpleTable)
	if !isSimple {
		rows, sc, err := resolveFrom(ctx, kv, stmt.From[0], outerRow, outerScope)
		return rows, sc, -1, err
	}
	name := qualifiedName(simple.Name)
	alias := name
	if simple.Alias != nil {
		alias = simple.Alias.Unquoted
	}
	// Non-table sources (CTE/vtab/table-func/view) go generic, except
	// vtab constraint pushdown.
	if sess != nil {
		if _, isCTE := sess.ctes[strings.ToLower(name)]; isCTE {
			rows, sc, err := resolveFrom(ctx, kv, stmt.From[0], outerRow, outerScope)
			return rows, sc, -1, err
		}
		if sess.prep != nil {
			if _, isTF := sess.prep.tableFuncs[name]; isTF {
				rows, sc, err := resolveFrom(ctx, kv, stmt.From[0], outerRow, outerScope)
				return rows, sc, -1, err
			}
		}
		if sess.eng != nil {
			if vt, isVT := sess.eng.virtualTable(name); isVT {
				constraints := extractConstraints(ctx, stmt.Where, vt)
				rows, sc, err := resolveFromConstraints(ctx, kv, stmt.From[0], outerRow, outerScope, constraints)
				return rows, sc, -1, err
			}
		}
	}
	schema, err := loadSchema(ctx, kv, name)
	if err != nil {
		return nil, nil, -1, err
	}
	if schema.ViewSQL != "" {
		rows, sc, err := resolveFrom(ctx, kv, stmt.From[0], outerRow, outerScope)
		return rows, sc, -1, err
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "select", name, ""); err != nil {
			return nil, nil, -1, err
		}
	}
	sc := tableScope(schema, alias)
	b := &binder{sess: sess, scope: sc, outerRow: outerRow, outerScope: outerScope}

	grouped := len(stmt.GroupBy) > 0 || stmt.Having != nil
	for _, c := range stmt.Columns {
		if !c.Star && (exprContainsAggregate(c.Expr, sessEng(sess)) || exprContainsWindow(c.Expr)) {
			grouped = true
		}
	}
	// PK point lookup.
	if stmt.Where != nil && !grouped && !stmt.Distinct && len(stmt.DistinctOn) == 0 {
		if pkVal, ok := pkEqualityValue(ctx, stmt.Where, schema, b); ok {
			coerced, err := coercePKValue(schema, pkVal)
			if err == nil {
				ks, err := encodePK([]any{coerced})
				if err != nil {
					return nil, nil, -1, err
				}
				data, found, err := kv.Get(ctx, rowKey(name, ks))
				if err != nil {
					return nil, nil, -1, err
				}
				if !found {
					return nil, sc, -1, nil
				}
				row, err := decodeRowForSchema(schema, data)
				if err != nil {
					return nil, nil, -1, err
				}
				return []api.Row{qualifyRow(fillRowDefaults(schema, row), alias, sc.sources[0].cols)}, sc, -1, nil
			}
		}
		// Declared-index candidates.
		if plan := planIndex(ctx, stmt.Where, schema, b); plan != nil {
			pks, err := planCandidatePKs(ctx, kv, schema, plan)
			if err != nil {
				return nil, nil, -1, err
			}
			rows, err := fetchRowsByPK(ctx, kv, schema, alias, pks)
			return rows, sc, -1, err
		}
	}
	// LIMIT pushdown: no ORDER BY/GROUP/DISTINCT/window — stream scan,
	// filter, stop at limit+offset.
	if stmt.Limit != nil && len(stmt.OrderBy) == 0 && !grouped && !stmt.Distinct && len(stmt.DistinctOn) == 0 {
		limit, offset, err := limitValues(ctx, stmt.Limit, b)
		if err != nil {
			return nil, nil, -1, err
		}
		if limit >= 0 {
			incrFullTableScans()
			var rows []api.Row
			var skipped int64
			err = scanTableRows(ctx, kv, schema, func(_ string, row api.Row) (bool, error) {
				qrow := qualifyRow(fillRowDefaults(schema, row), alias, sc.sources[0].cols)
				if stmt.Where != nil {
					val, known, err := evalBool(ctx, stmt.Where, qrow, b)
					if err != nil {
						return false, err
					}
					if !known || !val {
						return true, nil
					}
				}
				if skipped < offset {
					skipped++
					return true, nil
				}
				rows = append(rows, qrow)
				return int64(len(rows)) < limit, nil
			})
			if err != nil {
				return nil, nil, -1, err
			}
			return rows, sc, limit, nil
		}
	}
	incrFullTableScans()
	var rows []api.Row
	err = scanTableRows(ctx, kv, schema, func(_ string, row api.Row) (bool, error) {
		rows = append(rows, qualifyRow(fillRowDefaults(schema, row), alias, sc.sources[0].cols))
		return true, nil
	})
	if err != nil {
		return nil, nil, -1, err
	}
	return rows, sc, -1, nil
}

func coercePKValue(schema *Schema, v any) (any, error) {
	pk, ok := schema.PrimaryKeyColumn()
	if !ok {
		return v, nil
	}
	return coerceForColumn(pk, v)
}

func fetchRowsByPK(ctx context.Context, kv api.KVService, schema *Schema, alias string, pks []string) ([]api.Row, error) {
	sc := tableScope(schema, alias)
	rows := make([]api.Row, 0, len(pks))
	bufKV, isBuf := kv.(api.BufferKVService)
	var buf []byte
	for _, pk := range pks {
		var data []byte
		var found bool
		var err error
		if isBuf {
			var fetched []byte
			fetched, found, err = bufKV.GetInto(ctx, rowKey(schema.Table, pk), buf)
			buf = fetched[:0]
			data = fetched
		} else {
			data, found, err = kv.Get(ctx, rowKey(schema.Table, pk))
		}
		if err != nil {
			return nil, err
		}
		if !found {
			continue // stale index entry tolerated; WHERE re-check governs
		}
		row, err := decodeRowForSchema(schema, data)
		if err != nil {
			return nil, err
		}
		rows = append(rows, qualifyRow(fillRowDefaults(schema, row), alias, sc.sources[0].cols))
	}
	return rows, nil
}

// extractConstraints pulls equality/range predicates for vtab pushdown.
func extractConstraints(ctx context.Context, where ast.Expr, vt api.SQLVirtualTable) []api.SQLConstraint {
	if where == nil {
		return nil
	}
	cols := map[string]bool{}
	for _, c := range vt.Columns() {
		cols[strings.ToLower(c.Name)] = true
	}
	sess := sessFrom(ctx)
	b := &binder{sess: sess}
	var out []api.SQLConstraint
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		be, ok := e.(*ast.BinaryExpr)
		if !ok {
			return
		}
		if be.Op == lexer.AND {
			walk(be.Left)
			walk(be.Right)
			return
		}
		op := map[lexer.TokenType]string{lexer.EQ: "=", lexer.LT: "<", lexer.LTE: "<=", lexer.GT: ">", lexer.GTE: ">="}[be.Op]
		if op == "" {
			return
		}
		for _, pair := range [][2]ast.Expr{{be.Left, be.Right}, {be.Right, be.Left}} {
			bare, _, isCol := columnRef(pair[0])
			if isCol && cols[strings.ToLower(bare)] {
				v, err := evalValue(ctx, pair[1], nil, b)
				if err == nil {
					v, _ = unwrapCollated(v)
					out = append(out, api.SQLConstraint{Column: bare, Op: op, Value: v})
				}
				return
			}
		}
	}
	walk(where)
	return out
}

// scanTableRows walks a table's rows in key order, decoded+typed.
func scanTableRows(ctx context.Context, kv api.KVService, schema *Schema, fn func(key string, row api.Row) (bool, error)) error {
	if ss, ok := kv.(api.KVStreamScanner); ok {
		return ss.ScanStream(ctx, rowPrefix(schema.Table), func(k string, v []byte) (bool, error) {
			row, err := decodeRowForSchema(schema, v)
			if err != nil {
				return false, fmt.Errorf("sql: corrupt row at %q: %w", k, err)
			}
			return fn(k, row)
		})
	}
	cursor := ""
	for {
		items, next, err := kv.Scan(ctx, rowPrefix(schema.Table), 500, cursor)
		if err != nil {
			return err
		}
		keys := make([]string, 0, len(items))
		for k := range items {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			row, err := decodeRowForSchema(schema, items[k])
			if err != nil {
				return fmt.Errorf("sql: corrupt row at %q: %w", k, err)
			}
			keep, err := fn(k, row)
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

func limitValues(ctx context.Context, lim *ast.LimitClause, b *binder) (limit, offset int64, err error) {
	limit = -1
	if lim.Count != nil {
		v, err := valueFromExpr(ctx, lim.Count, b)
		if err != nil {
			return 0, 0, err
		}
		n, ok := toInt64(arithOperand(v))
		if !ok {
			return 0, 0, fmt.Errorf("sql: LIMIT value must be an integer")
		}
		limit = n
	}
	if lim.Offset != nil {
		v, err := valueFromExpr(ctx, lim.Offset, b)
		if err != nil {
			return 0, 0, err
		}
		n, ok := toInt64(arithOperand(v))
		if !ok {
			return 0, 0, fmt.Errorf("sql: OFFSET value must be an integer")
		}
		offset = n
		if offset < 0 {
			offset = 0
		}
	}
	return limit, offset, nil
}

func applyLimitVals(vals [][]any, lim *ast.LimitClause, ctx context.Context, b *binder) ([][]any, error) {
	limit, offset, err := limitValues(ctx, lim, b)
	if err != nil {
		return nil, err
	}
	if offset >= int64(len(vals)) {
		return [][]any{}, nil
	}
	vals = vals[offset:]
	if limit >= 0 && limit < int64(len(vals)) {
		vals = vals[:limit]
	}
	return vals, nil
}

type workRow struct {
	row   api.Row
	group []api.Row
}

// ---- grouping ----

type group struct {
	rep  api.Row
	rows []api.Row
	keys []any
}

func groupRows(ctx context.Context, stmt *ast.SelectStmt, rows []api.Row, b *binder) ([]group, error) {
	if len(stmt.GroupBy) == 0 {
		rep := api.Row{}
		if len(rows) > 0 {
			rep = rows[0]
		}
		return []group{{rep: rep, rows: rows}}, nil
	}
	groups := map[string]*group{}
	var order []string
	for _, row := range rows {
		keys := make([]any, len(stmt.GroupBy))
		for i, g := range stmt.GroupBy {
			expr := g
			if isOrdinal(g) {
				ord := ordinalValue(g)
				if ord < 1 || ord > len(stmt.Columns) || stmt.Columns[ord-1].Star {
					return nil, fmt.Errorf("sql: GROUP BY ordinal %d out of range", ord)
				}
				expr = stmt.Columns[ord-1].Expr
			}
			v, err := evalValue(ctx, expr, row, b)
			if err != nil {
				return nil, err
			}
			v, _ = unwrapCollated(v)
			keys[i] = v
		}
		k := rowKeyOf(keys)
		g, ok := groups[k]
		if !ok {
			g = &group{rep: row, keys: keys}
			groups[k] = g
			order = append(order, k)
		}
		g.rows = append(g.rows, row)
	}
	out := make([]group, 0, len(order))
	for _, k := range order {
		out = append(out, *groups[k])
	}
	return out, nil
}

// validateGroupedProjection: plain column refs outside aggregates must
// be GROUP BY keys (or aliases thereof).
func validateGroupedProjection(stmt *ast.SelectStmt, b *binder) error {
	if len(stmt.GroupBy) == 0 {
		// Single implicit group: plain columns are arbitrary-row values.
		// Allow only if every projection is aggregate/constant, or the
		// min/max bare-column idiom (single MIN/MAX aggregate).
		aggCount := 0
		hasMinMax := false
		for _, c := range stmt.Columns {
			if c.Star {
				return fmt.Errorf("sql: SELECT * is not supported with aggregates")
			}
			walkExpr(c.Expr, func(e ast.Expr) {
				if fc, ok := e.(*ast.FuncCall); ok && fc.Over == nil && (isBuiltinAggregate(strings.ToLower(qualifiedName(fc.Name))) || (b.sess != nil && b.sess.eng != nil && b.sess.eng.isAggregateName(strings.ToLower(qualifiedName(fc.Name))))) {
					aggCount++
					n := strings.ToLower(qualifiedName(fc.Name))
					if n == "min" || n == "max" {
						hasMinMax = true
					}
				}
			})
		}
		for _, c := range stmt.Columns {
			var bareErr error
			walkOutsideAgg(c.Expr, b, func(e ast.Expr) {
				if _, _, isCol := columnRef(e); isCol {
					if !(aggCount == 1 && hasMinMax) {
						bareErr = fmt.Errorf("sql: column %s must appear in GROUP BY or be aggregated", exprText(e))
					}
				}
			})
			if bareErr != nil {
				return bareErr
			}
		}
		return nil
	}
	groupKeys := map[string]bool{}
	for _, g := range stmt.GroupBy {
		expr := g
		if isOrdinal(g) {
			ord := ordinalValue(g)
			if ord >= 1 && ord <= len(stmt.Columns) {
				expr = stmt.Columns[ord-1].Expr
			}
		}
		if bare, qualified, isCol := columnRef(expr); isCol {
			groupKeys[strings.ToLower(bare)] = true
			if qualified != "" {
				groupKeys[strings.ToLower(qualified)] = true
			}
			// also qualified form via scope
			if ci, ok := lookupInScope(b.scope, bare, ""); ok {
				groupKeys[strings.ToLower(ci.qual+"."+ci.name)] = true
			}
		}
	}
	for _, c := range stmt.Columns {
		if c.Star {
			return fmt.Errorf("sql: SELECT * is not supported with GROUP BY")
		}
		var bareErr error
		walkOutsideAgg(c.Expr, b, func(e ast.Expr) {
			if bareErr != nil {
				return
			}
			if bare, qualified, isCol := columnRef(e); isCol {
				if groupKeys[strings.ToLower(bare)] || (qualified != "" && groupKeys[strings.ToLower(qualified)]) {
					return
				}
				if ci, ok := lookupInScope(b.scope, bare, ""); ok && groupKeys[strings.ToLower(ci.qual+"."+ci.name)] {
					return
				}
				bareErr = fmt.Errorf("sql: column %s must appear in GROUP BY or be aggregated", exprText(e))
			}
		})
		if bareErr != nil {
			return bareErr
		}
	}
	return nil
}

// walkOutsideAgg visits expr nodes not inside an aggregate/window call.
func walkOutsideAgg(expr ast.Expr, b *binder, fn func(ast.Expr)) {
	if expr == nil {
		return
	}
	if fc, ok := expr.(*ast.FuncCall); ok {
		name := strings.ToLower(qualifiedName(fc.Name))
		var eng *Engine
		if b != nil && b.sess != nil {
			eng = b.sess.eng
		}
		isAgg := isAggCall(name, len(fc.Args), eng)
		if isAgg || fc.Over != nil {
			return
		}
	}
	fn(expr)
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		walkOutsideAgg(e.Left, b, fn)
		walkOutsideAgg(e.Right, b, fn)
	case *ast.UnaryExpr:
		walkOutsideAgg(e.Expr, b, fn)
	case *ast.IsNullExpr:
		walkOutsideAgg(e.Expr, b, fn)
	case *ast.LikeExpr:
		walkOutsideAgg(e.Expr, b, fn)
		walkOutsideAgg(e.Pattern, b, fn)
	case *ast.BetweenExpr:
		walkOutsideAgg(e.Expr, b, fn)
		walkOutsideAgg(e.Lo, b, fn)
		walkOutsideAgg(e.Hi, b, fn)
	case *ast.InExpr:
		walkOutsideAgg(e.Expr, b, fn)
		for _, item := range e.List {
			walkOutsideAgg(item, b, fn)
		}
	case *ast.FuncCall:
		for _, a := range e.Args {
			walkOutsideAgg(a, b, fn)
		}
	case *ast.CaseExpr:
		walkOutsideAgg(e.Operand, b, fn)
		for _, w := range e.Whens {
			walkOutsideAgg(w.Cond, b, fn)
			walkOutsideAgg(w.Result, b, fn)
		}
		walkOutsideAgg(e.Else, b, fn)
	case *ast.CastExpr:
		walkOutsideAgg(e.Expr, b, fn)
	}
}

// ---- projection ----

func projectionCols(stmt *ast.SelectStmt, sc *scope) ([]string, error) {
	var cols []string
	for _, c := range stmt.Columns {
		if c.Star {
			if c.Qualifier != nil && len(c.Qualifier.Parts) >= 2 {
				qual := c.Qualifier.Parts[len(c.Qualifier.Parts)-2].Unquoted
				found := false
				for _, src := range sc.sources {
					if strings.EqualFold(src.alias, qual) {
						found = true
						for _, col := range src.cols {
							cols = append(cols, col.name)
						}
					}
				}
				if !found {
					return nil, fmt.Errorf("sql: no such table/alias in SELECT *: %s", qual)
				}
				continue
			}
			for _, col := range sc.allCols() {
				cols = append(cols, col.name)
			}
			continue
		}
		if c.Alias != nil {
			cols = append(cols, c.Alias.Unquoted)
		} else if bare, _, isCol := columnRef(c.Expr); isCol {
			// canonical declared spelling
			if ci, ok := lookupInScope(sc, bare, ""); ok {
				cols = append(cols, ci.name)
			} else {
				cols = append(cols, bare)
			}
		} else {
			cols = append(cols, exprText(c.Expr))
		}
	}
	return cols, nil
}

func projectRow(ctx context.Context, stmt *ast.SelectStmt, sc *scope, row api.Row, b *binder) ([]any, error) {
	var vals []any
	for _, c := range stmt.Columns {
		if c.Star {
			if c.Qualifier != nil && len(c.Qualifier.Parts) >= 2 {
				qual := c.Qualifier.Parts[len(c.Qualifier.Parts)-2].Unquoted
				for _, src := range sc.sources {
					if strings.EqualFold(src.alias, qual) {
						for _, col := range src.cols {
							vals = append(vals, row[src.alias+"."+col.name])
						}
					}
				}
				continue
			}
			for _, src := range sc.sources {
				for _, col := range src.cols {
					if v, present := lookupRowKey(row, src.alias, col.name); present {
						vals = append(vals, v)
					} else {
						vals = append(vals, row[col.name])
					}
				}
			}
			continue
		}
		v, err := evalValue(ctx, c.Expr, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		vals = append(vals, v)
	}
	return vals, nil
}

// ---- ordering ----

func orderKeyValue(ctx context.Context, expr ast.Expr, row api.Row, b *binder, outCols []string, outVals []any) (any, string, error) {
	if isOrdinal(expr) {
		ord := ordinalValue(expr)
		if ord < 1 || ord > len(outVals) {
			return nil, "", fmt.Errorf("sql: ORDER BY ordinal %d out of range", ord)
		}
		return outVals[ord-1], "", nil
	}
	// Output alias / column name takes precedence in ORDER BY when the
	// name matches an output column and is not a scope column... SQLite:
	// alias wins. Implement: bare name matching alias -> output value.
	if bare, qualified, isCol := columnRef(expr); isCol && qualified == "" && b.aliases != nil {
		if _, isAlias := b.aliases[strings.ToLower(bare)]; isAlias {
			for i, c := range outCols {
				if strings.EqualFold(c, bare) {
					return outVals[i], "", nil
				}
			}
		}
	}
	v, err := evalValue(ctx, expr, row, b)
	if err != nil {
		// Fall back to output column by name.
		if bare, qualified, isCol := columnRef(expr); isCol && qualified == "" {
			for i, c := range outCols {
				if strings.EqualFold(c, bare) {
					return outVals[i], "", nil
				}
			}
		}
		return nil, "", err
	}
	v, coll := unwrapCollated(v)
	if coll == "" {
		if _, c, ok := columnAffinityOf(expr, b); ok {
			coll = c
		}
	}
	return v, coll, nil
}

func compareOrderKeys(aKeys []any, aColls []string, bKeys []any, bColls []string, items []ast.OrderByItem, sess *session) int {
	for i, item := range items {
		av, bv := aKeys[i], bKeys[i]
		if av == nil || bv == nil {
			if av == nil && bv == nil {
				continue
			}
			// NULL is smallest (SQLite): ASC first, DESC last, unless
			// NULLS FIRST/LAST overrides.
			nullsFirst := !item.Desc
			if item.NullsFirst != nil {
				nullsFirst = *item.NullsFirst
			}
			if av == nil {
				if nullsFirst {
					return -1
				}
				return 1
			}
			if nullsFirst {
				return 1
			}
			return -1
		}
		collName := aColls[i]
		if collName == "" {
			collName = bColls[i]
		}
		var collFn func(string, string) int
		if collName != "" && sess != nil && sess.eng != nil {
			collFn, _ = sess.eng.collation(collName)
		}
		cmp, _ := compareWithCollation(av, bv, collFn)
		if cmp != 0 {
			if item.Desc {
				return -cmp
			}
			return cmp
		}
	}
	return 0
}

type projRow struct {
	vals  []any
	row   api.Row
	group []api.Row
	idx   int
}

func sortProjected(ctx context.Context, stmt *ast.SelectStmt, projected []projRow, b *binder, outCols []string) error {
	keys := make([][]any, len(projected))
	colls := make([][]string, len(projected))
	for i, p := range projected {
		pb := *b
		if p.group != nil {
			pb.agg = &aggContext{rows: p.group, base: b}
		}
		keys[i] = make([]any, len(stmt.OrderBy))
		colls[i] = make([]string, len(stmt.OrderBy))
		for j, item := range stmt.OrderBy {
			k, coll, err := orderKeyValue(ctx, item.Expr, p.row, &pb, outCols, p.vals)
			if err != nil {
				return err
			}
			keys[i][j], colls[i][j] = k, coll
		}
	}
	idx := make([]int, len(projected))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(x, y int) bool {
		return compareOrderKeys(keys[idx[x]], colls[idx[x]], keys[idx[y]], colls[idx[y]], stmt.OrderBy, b.sess) < 0
	})
	sorted := make([]projRow, len(projected))
	for i, id := range idx {
		sorted[i] = projected[id]
	}
	copy(projected, sorted)
	return nil
}

func topKProjected(ctx context.Context, stmt *ast.SelectStmt, projected []projRow, b *binder, outCols []string, k int) ([]projRow, error) {
	// Bounded selection: keep k smallest via repeated partition is
	// overkill; sort keys only for candidate window using a simple heap
	// substitute: sort indices but only materialize... For honesty this
	// still sorts; the win is avoiding full row copies. Implement a real
	// max-heap over indices.
	keys := make([][]any, len(projected))
	colls := make([][]string, len(projected))
	for i, p := range projected {
		pb := *b
		if p.group != nil {
			pb.agg = &aggContext{rows: p.group, base: b}
		}
		keys[i] = make([]any, len(stmt.OrderBy))
		colls[i] = make([]string, len(stmt.OrderBy))
		for j, item := range stmt.OrderBy {
			key, coll, err := orderKeyValue(ctx, item.Expr, p.row, &pb, outCols, p.vals)
			if err != nil {
				return nil, err
			}
			keys[i][j], colls[i][j] = key, coll
		}
	}
	less := func(x, y int) bool {
		return compareOrderKeys(keys[x], colls[x], keys[y], colls[y], stmt.OrderBy, b.sess) < 0
	}
	heap := make([]int, 0, k)
	push := func(id int) {
		heap = append(heap, id)
		for i := len(heap) - 1; i > 0; {
			parent := (i - 1) / 2
			if less(heap[parent], heap[i]) {
				heap[parent], heap[i] = heap[i], heap[parent]
				i = parent
			} else {
				break
			}
		}
	}
	popMax := func() {
		heap[0] = heap[len(heap)-1]
		heap = heap[:len(heap)-1]
		for i := 0; ; {
			l, r, largest := 2*i+1, 2*i+2, i
			if l < len(heap) && less(heap[largest], heap[l]) {
				largest = l
			}
			if r < len(heap) && less(heap[largest], heap[r]) {
				largest = r
			}
			if largest == i {
				break
			}
			heap[i], heap[largest] = heap[largest], heap[i]
			i = largest
		}
	}
	for i := range projected {
		if len(heap) < k {
			push(i)
		} else if less(i, heap[0]) {
			popMax()
			push(i)
		}
	}
	sort.SliceStable(heap, func(x, y int) bool { return less(heap[x], heap[y]) })
	out := make([]projRow, len(heap))
	for i, id := range heap {
		out[i] = projected[id]
	}
	return out, nil
}
