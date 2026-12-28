package sql

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sqlparser/ast"

	"github.com/oarkflow/velocity/v2/api"
)

// session carries per-statement execution state through ctx: bound
// placeholder values, CTEs, table-function calls extracted by the
// preprocessor, RETURNING output, limits. Internal execution functions
// retrieve it with sessFrom(ctx); a nil session means a bare internal
// call (tests), in which case defaults apply.
type session struct {
	eng   *Engine
	kv    api.KVService
	ctx   context.Context
	query string
	args  []any

	paramVals map[*ast.Param]any
	prep      *preprocessed
	ctes      map[string]*cteSource
	depth     int

	returning *resultSet
	lastID    *int64
	rowsOut   int64
	tx        *tx
	cancel    context.CancelFunc
	fkSchemas []*Schema // per-statement cache for FK referencing checks
}

type sessionKey struct{}

func sessFrom(ctx context.Context) *session {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(sessionKey{}).(*session)
	return s
}

func newSession(eng *Engine, ctx context.Context, query string, args []any) *session {
	s := &session{eng: eng, kv: eng.kv, query: query, args: args, ctes: map[string]*cteSource{}}
	if eng.opts.queryTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, eng.opts.queryTimeout)
		s.cancel = cancel
	}
	s.ctx = context.WithValue(ctx, sessionKey{}, s)
	return s
}

func (s *session) childCTEs() *session {
	// CTE scope is inherited by subqueries; copy-on-write at definition.
	return s
}

func (s *session) checkCtx() error {
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	default:
		return nil
	}
}

func (s *session) countRow() error {
	s.rowsOut++
	if s.eng != nil && s.eng.opts.maxRows > 0 && s.rowsOut > s.eng.opts.maxRows {
		return fmt.Errorf("sql: result exceeds max rows limit (%d)", s.eng.opts.maxRows)
	}
	if s.rowsOut%1024 == 0 {
		return s.checkCtx()
	}
	return nil
}

// collectParams finds every placeholder in the AST in textual order
// (TokPos), so binding order matches the SQL text regardless of AST
// shape. numInput is the positional count; namedInput if any :name/@name.
func collectParams(stmt ast.Statement) (params []*ast.Param, numInput int, named bool) {
	seen := map[*ast.Param]bool{}
	var walk func(v reflect.Value, depth int)
	walk = func(v reflect.Value, depth int) {
		if depth > 200 || !v.IsValid() {
			return
		}
		switch v.Kind() {
		case reflect.Pointer, reflect.Interface:
			if v.IsNil() {
				return
			}
			if p, ok := v.Interface().(*ast.Param); ok {
				if !seen[p] {
					seen[p] = true
					params = append(params, p)
				}
				return
			}
			walk(v.Elem(), depth+1)
		case reflect.Struct:
			t := v.Type()
			for i := 0; i < v.NumField(); i++ {
				if t.Field(i).PkgPath != "" {
					continue // unexported
				}
				walk(v.Field(i), depth+1)
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), depth+1)
			}
		}
	}
	walk(reflect.ValueOf(stmt), 0)
	sort.Slice(params, func(i, j int) bool { return params[i].TokPos < params[j].TokPos })
	positional := 0
	for _, p := range params {
		raw := string(p.Raw)
		switch {
		case raw == "?":
			positional++
			if positional > numInput {
				numInput = positional
			}
		case strings.HasPrefix(raw, "$"):
			if n, err := strconv.Atoi(raw[1:]); err == nil && n > numInput {
				numInput = n
			}
		default:
			named = true
		}
	}
	return params, numInput, named
}

// bindParams binds args to the plan's placeholders exactly once, before
// execution — so LIMIT ?, subquery placeholders, and repeated per-row
// evaluation all see the same values, and arg-count errors are loud.
func (s *session) bindParams(ent *planEntry) error {
	s.paramVals = make(map[*ast.Param]any, len(ent.params))
	var positional []any
	named := map[string]any{}
	for _, a := range s.args {
		switch t := a.(type) {
		case sql.NamedArg:
			named[strings.ToLower(t.Name)] = t.Value
		case map[string]any:
			for k, v := range t {
				named[strings.ToLower(k)] = v
			}
		default:
			positional = append(positional, a)
		}
	}
	usedPos := 0
	usedNamed := map[string]bool{}
	nextQ := 0
	for _, p := range ent.params {
		raw := string(p.Raw)
		var v any
		switch {
		case raw == "?":
			nextQ++
			if nextQ > len(positional) {
				return fmt.Errorf("sql: query has more placeholders than supplied arguments")
			}
			v = positional[nextQ-1]
			if nextQ > usedPos {
				usedPos = nextQ
			}
		case strings.HasPrefix(raw, "$"):
			n, err := strconv.Atoi(raw[1:])
			if err != nil || n < 1 {
				return fmt.Errorf("sql: invalid placeholder %q", raw)
			}
			if n > len(positional) {
				return fmt.Errorf("sql: placeholder $%d has no argument", n)
			}
			v = positional[n-1]
			if n > usedPos {
				usedPos = n
			}
		case strings.HasPrefix(raw, ":") || strings.HasPrefix(raw, "@"):
			name := strings.ToLower(raw[1:])
			val, ok := named[name]
			if !ok {
				return fmt.Errorf("sql: no argument for named placeholder %q", raw)
			}
			usedNamed[name] = true
			v = val
		default:
			return fmt.Errorf("sql: unsupported placeholder %q", raw)
		}
		nv, err := normalizeArg(v)
		if err != nil {
			return err
		}
		s.paramVals[p] = nv
	}
	if usedPos < len(positional) {
		return fmt.Errorf("sql: %d argument(s) supplied but query uses %d", len(positional), usedPos)
	}
	for name := range named {
		if !usedNamed[name] {
			return fmt.Errorf("sql: named argument %q not used by query", name)
		}
	}
	return nil
}

func (s *session) paramValue(p *ast.Param) (any, error) {
	if s == nil || s.paramVals == nil {
		return nil, fmt.Errorf("sql: placeholder %q evaluated without bound arguments", string(p.Raw))
	}
	v, ok := s.paramVals[p]
	if !ok {
		return nil, fmt.Errorf("sql: placeholder %q was not bound", string(p.Raw))
	}
	return v, nil
}

// ---- statement entry points ----

func (e *Engine) traceSpan(ctx context.Context, op, query string) (context.Context, func(error)) {
	if e.tracer == nil {
		return ctx, func(error) {}
	}
	ctx, end := e.tracer.StartSpan(ctx, op)
	e.tracer.SetAttribute(ctx, "db.operation", queryType(query))
	return ctx, func(err error) {
		if err != nil {
			e.tracer.RecordError(ctx, err)
		}
		end()
	}
}

func isSelectStmt(stmt ast.Statement) bool {
	_, ok := stmt.(*ast.SelectStmt)
	return ok
}
func isExplainStmt(stmt ast.Statement) bool {
	_, ok := stmt.(*ast.ExplainStmt)
	return ok
}

// runStatement is the shared Exec/Query core. write=true takes the
// exclusive lock; SELECT takes the shared lock. Re-entrant calls from
// hooks (session already present for this engine) skip locking.
func (e *Engine) runStatement(ctx context.Context, query string, args []any, wantSelect bool, tx *tx) (int64, *resultSet, []undoFn, error) {
	if sess := sessFrom(ctx); sess != nil && sess.eng == e && tx == nil {
		// Hook re-entry: run inline without re-locking.
		return e.runStatementLocked(ctx, query, args, wantSelect, tx, sess)
	}
	ent, cached, err := e.getPlan(query)
	if err != nil {
		return 0, nil, nil, err
	}
	defer e.releasePlan(ent, cached)
	write := !isSelectStmt(ent.stmt) && !isExplainStmt(ent.stmt)
	if write {
		e.rwMu.Lock()
		defer e.rwMu.Unlock()
	} else {
		e.rwMu.RLock()
		defer e.rwMu.RUnlock()
	}
	sess := newSession(e, ctx, query, args)
	sess.prep = ent.prep
	sess.tx = tx
	if err := sess.bindParams(ent); err != nil {
		return 0, nil, nil, err
	}
	return e.execPlan(sess, ent, wantSelect)
}

func (e *Engine) runStatementLocked(ctx context.Context, query string, args []any, wantSelect bool, tx *tx, parent *session) (int64, *resultSet, []undoFn, error) {
	ent, cached, err := e.getPlan(query)
	if err != nil {
		return 0, nil, nil, err
	}
	defer e.releasePlan(ent, cached)
	sess := newSession(e, ctx, query, args)
	sess.prep = ent.prep
	sess.tx = tx
	sess.ctes = parent.ctes
	if err := sess.bindParams(ent); err != nil {
		return 0, nil, nil, err
	}
	return e.execPlan(sess, ent, wantSelect)
}

func (e *Engine) execPlan(sess *session, ent *planEntry, wantSelect bool) (int64, *resultSet, []undoFn, error) {
	if sess.cancel != nil {
		defer sess.cancel()
	}
	ctx := sess.ctx
	if err := e.runHooks(ctx, api.SQLHookEvent{Kind: "statement", Query: sess.query}); err != nil {
		return 0, nil, nil, err
	}
	stmt := ent.stmt
	if explain, ok := stmt.(*ast.ExplainStmt); ok {
		lines, err := explainStatement(ctx, e.kv, explain.Stmt)
		if err != nil {
			return 0, nil, nil, err
		}
		rs := &resultSet{cols: []string{"plan"}}
		for _, l := range lines {
			rs.vals = append(rs.vals, []any{l})
		}
		return 0, rs, nil, nil
	}
	if sess.prep.isSpecial() {
		n, undos, err := execStatement(ctx, e.kv, stmt)
		if err != nil {
			return 0, nil, nil, err
		}
		if wantSelect && sess.returning != nil {
			return n, sess.returning, undos, nil
		}
		if sess.returning == nil {
			sess.returning = &resultSet{}
		}
		return n, sess.returning, undos, nil
	}
	if sel, ok := stmt.(*ast.SelectStmt); ok {
		if !wantSelect {
			return 0, nil, nil, fmt.Errorf("sql: use Query, not Exec, for SELECT statements")
		}
		rs, err := selectResult(ctx, e.kv, sel, nil)
		return 0, rs, nil, err
	}
	if wantSelect {
		// Query on DML with RETURNING is allowed (rows returned).
		n, undos, err := execStatement(ctx, e.kv, stmt)
		if err != nil {
			return 0, nil, nil, err
		}
		if sess.returning != nil {
			return n, sess.returning, undos, nil
		}
		return 0, nil, nil, fmt.Errorf("sql: Query only accepts SELECT (or DML with RETURNING), got %s", queryType(sess.query))
	}
	n, undos, err := execStatement(ctx, e.kv, stmt)
	if err != nil {
		return 0, nil, nil, err
	}
	if sess.lastID != nil {
		e.setLastID(*sess.lastID)
	}
	return n, sess.returning, undos, nil
}

func (e *Engine) Exec(ctx context.Context, query string, args ...any) (n int64, err error) {
	ctx, end := e.traceSpan(ctx, "sql.Exec", query)
	defer func() { end(err) }()
	n, _, _, err = e.runStatement(ctx, query, args, false, nil)
	return n, err
}

func (e *Engine) Query(ctx context.Context, query string, args ...any) (rows []api.Row, err error) {
	ctx, end := e.traceSpan(ctx, "sql.Query", query)
	defer func() { end(err) }()
	_, rs, _, err := e.runStatement(ctx, query, args, true, nil)
	if err != nil {
		return nil, err
	}
	return rs.rows(), nil
}

func (e *Engine) QueryOrdered(ctx context.Context, query string, args ...any) (*api.SQLResult, error) {
	_, rs, _, err := e.runStatement(ctx, query, args, true, nil)
	if err != nil {
		return nil, err
	}
	return rs.toAPI(), nil
}

func (e *Engine) ExecReturning(ctx context.Context, query string, args ...any) (int64, *api.SQLResult, error) {
	n, rs, _, err := e.runStatement(ctx, query, args, false, nil)
	if err != nil {
		return 0, nil, err
	}
	if rs == nil {
		rs = &resultSet{}
	}
	return n, rs.toAPI(), nil
}

// resultSet is an ordered result: cols (duplicates preserved) + vals.
type resultSet struct {
	cols []string
	vals [][]any
}

func (rs *resultSet) rows() []api.Row {
	if rs == nil {
		return nil
	}
	out := make([]api.Row, len(rs.vals))
	for i, vals := range rs.vals {
		row := make(api.Row, len(rs.cols))
		for j, c := range rs.cols {
			if _, dup := row[c]; !dup {
				row[c] = vals[j]
			}
		}
		out[i] = row
	}
	return out
}

func (rs *resultSet) toAPI() *api.SQLResult {
	if rs == nil {
		return &api.SQLResult{}
	}
	return &api.SQLResult{Columns: rs.cols, Values: rs.vals, Rows: rs.rows()}
}

// ---- Prepared ----

type preparedStmt struct {
	eng    *Engine
	query  string
	parser interface{ Reset([]byte) }
	ent    *planEntry
	closed bool
}

func (e *Engine) Prepare(ctx context.Context, query string) (api.PreparedSQL, error) {
	prep, err := preprocessForEngine(e, query)
	if err != nil {
		return nil, err
	}
	p, stmt, err := checkoutParser(prep.sql)
	if err != nil {
		return nil, err
	}
	ent := &planEntry{parser: p, stmt: stmt, prep: prep}
	ent.params, ent.numInput, ent.namedInput = collectParams(stmt)
	// Validate table existence / column references for SELECTs now, so
	// Prepare fails early like a real prepare (best-effort: DML tables).
	sess := newSession(e, ctx, query, nil)
	sess.prep = prep
	e.rwMu.RLock()
	verr := validateStatement(sess.ctx, e.kv, stmt)
	e.rwMu.RUnlock()
	if verr != nil {
		releaseParser(p)
		return nil, verr
	}
	return &preparedStmt{eng: e, query: query, ent: ent}, nil
}

func (p *preparedStmt) NumInput() int {
	if p.ent.namedInput {
		return -1
	}
	return p.ent.numInput
}

func (p *preparedStmt) Exec(ctx context.Context, args ...any) (int64, error) {
	if p.closed {
		return 0, fmt.Errorf("sql: prepared statement is closed")
	}
	n, _, _, err := p.run(ctx, args, false)
	return n, err
}

func (p *preparedStmt) Query(ctx context.Context, args ...any) (*api.SQLResult, error) {
	if p.closed {
		return nil, fmt.Errorf("sql: prepared statement is closed")
	}
	_, rs, _, err := p.run(ctx, args, true)
	if err != nil {
		return nil, err
	}
	return rs.toAPI(), nil
}

func (p *preparedStmt) run(ctx context.Context, args []any, wantSelect bool) (int64, *resultSet, []undoFn, error) {
	e := p.eng
	write := !isSelectStmt(p.ent.stmt) && !isExplainStmt(p.ent.stmt)
	if write {
		e.rwMu.Lock()
		defer e.rwMu.Unlock()
	} else {
		e.rwMu.RLock()
		defer e.rwMu.RUnlock()
	}
	sess := newSession(e, ctx, p.query, args)
	sess.prep = p.ent.prep
	if err := sess.bindParams(p.ent); err != nil {
		return 0, nil, nil, err
	}
	return e.execPlan(sess, p.ent, wantSelect)
}

func (p *preparedStmt) Close() error {
	if p.closed {
		return nil
	}
	p.closed = true
	releaseParser(p.ent.parser)
	return nil
}

var _ = time.Now
