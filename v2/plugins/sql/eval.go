package sql

// Expression evaluation with SQL three-valued logic.
//
// Every boolean context distinguishes TRUE / FALSE / UNKNOWN (NULL):
// comparisons with NULL are UNKNOWN, NOT UNKNOWN is UNKNOWN, AND/OR
// follow the SQL truth tables, IN/BETWEEN/LIKE propagate UNKNOWN, and a
// WHERE/HAVING/ON/CHECK clause keeps only TRUE. Unknown or ambiguous
// columns are errors (validated against the FROM scope), never NULL.

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sqlparser/ast"
	"github.com/oarkflow/sqlparser/lexer"

	"github.com/oarkflow/velocity/v2/api"
)

// collatedValue wraps a value with an explicit COLLATE.
type collatedValue struct {
	v         any
	collation string
}

func unwrapCollated(v any) (any, string) {
	if cv, ok := v.(collatedValue); ok {
		return cv.v, cv.collation
	}
	return v, ""
}

// intervalValue is INTERVAL n unit.
type intervalValue struct {
	months int64
	dur    time.Duration
}

type binder struct {
	sess       *session
	scope      *scope
	outerRow   api.Row
	outerScope *scope
	agg        *aggContext
	// aliases maps SELECT aliases to their expressions (ORDER BY/HAVING/
	// GROUP BY may reference them, SQLite-style).
	aliases map[string]ast.Expr
	depth   int
	// windowVals holds precomputed window-function values for the
	// current row, keyed by the FuncCall node.
	windowVals map[*ast.FuncCall]any
}

func (b *binder) withScope(s *scope) *binder {
	nb := *b
	nb.scope = s
	return &nb
}

func sessBinder(ctx context.Context) *binder {
	return &binder{sess: sessFrom(ctx)}
}

// columnRef returns bare + qualified ("alias.col") forms.
func columnRef(expr ast.Expr) (bare, qualified string, ok bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Unquoted, "", true
	case *ast.QualifiedIdent:
		if len(e.Parts) == 0 {
			return "", "", false
		}
		bare = e.Parts[len(e.Parts)-1].Unquoted
		if len(e.Parts) >= 2 {
			qualified = e.Parts[len(e.Parts)-2].Unquoted + "." + bare
		}
		return bare, qualified, true
	}
	return "", "", false
}

func columnName(expr ast.Expr) (string, bool) {
	bare, _, ok := columnRef(expr)
	return bare, ok
}

func qualifiedName(q *ast.QualifiedIdent) string {
	if q == nil || len(q.Parts) == 0 {
		return ""
	}
	return q.Parts[len(q.Parts)-1].Unquoted
}

// resolveColumn looks a column reference up in row using scope to pick
// the right source (qualified key), falling back to the bare key for
// unqualified single-table rows. Unknown/ambiguous = error when scope
// is known.
func resolveColumn(expr ast.Expr, row api.Row, b *binder) (any, error) {
	bare, qualified, _ := columnRef(expr)
	// SELECT alias reference (ORDER BY/HAVING/GROUP BY): only when the
	// name is not a real column (real column wins, per SQLite).
	if qualified == "" && b != nil && b.aliases != nil {
		if _, isCol := lookupInScope(b.scope, bare, ""); !isCol {
			if aliasExpr, ok := b.aliases[strings.ToLower(bare)]; ok {
				if b.depth > 8 {
					return nil, fmt.Errorf("sql: alias reference cycle at %q", bare)
				}
				nb := *b
				nb.depth++
				return evalValue(context.Background(), aliasExpr, row, &nb)
			}
		}
	}
	if qualified != "" {
		alias := qualified[:len(qualified)-len(bare)-1]
		if b != nil && b.scope != nil && !b.scope.hasAlias(alias) {
			// maybe outer scope
			if b.outerScope != nil && b.outerScope.hasAlias(alias) {
				if _, ok := lookupInScope(b.outerScope, bare, alias); !ok {
					return nil, fmt.Errorf("sql: no such column: %s", qualified)
				}
				if v, present := lookupRowKey(b.outerRow, alias, bare); present {
					return v, nil
				}
				return nil, nil
			}
			return nil, fmt.Errorf("sql: no such column: %s (unknown table/alias %q)", qualified, alias)
		}
		if b != nil && b.scope != nil {
			if _, ok := lookupInScope(b.scope, bare, alias); !ok {
				return nil, fmt.Errorf("sql: no such column: %s", qualified)
			}
		}
		if v, present := lookupRowKey(row, alias, bare); present {
			return v, nil
		}
		if b != nil && b.outerRow != nil {
			if v, present := lookupRowKey(b.outerRow, alias, bare); present {
				return v, nil
			}
		}
		// Column exists in scope but row has no key (NULL padding shape):
		// treat as NULL only if scope confirmed it above.
		if b != nil && b.scope != nil {
			return nil, nil
		}
		return nil, fmt.Errorf("sql: no such column: %s", qualified)
	}
	// Bare reference.
	if b != nil && b.scope != nil {
		ci, status := lookupInScopeStatus(b.scope, bare, "")
		switch status {
		case lookupFound:
			if v, present := lookupRowKey(row, ci.qual, bare); present {
				return v, nil
			}
			if v, present := row[bare]; present {
				return v, nil
			}
			return nil, nil
		case lookupAmbiguous:
			return nil, fmt.Errorf("sql: ambiguous column name: %s", bare)
		}
		// Not in inner scope: correlated outer reference?
		if b.outerScope != nil {
			ci, status := lookupInScopeStatus(b.outerScope, bare, "")
			if status == lookupFound {
				if v, present := lookupRowKey(b.outerRow, ci.qual, bare); present {
					return v, nil
				}
				if v, present := b.outerRow[bare]; present {
					return v, nil
				}
				return nil, nil
			}
			if status == lookupAmbiguous {
				return nil, fmt.Errorf("sql: ambiguous column name: %s", bare)
			}
		}
		// Zero-arg keyword functions as bare identifiers.
		if v, ok, err := keywordValue(bare); ok {
			return v, err
		}
		return nil, fmt.Errorf("sql: no such column: %s", bare)
	}
	if v, present := row[bare]; present {
		return v, nil
	}
	if b != nil && b.outerRow != nil {
		if v, present := b.outerRow[bare]; present {
			return v, nil
		}
	}
	if v, ok, err := keywordValue(bare); ok {
		return v, err
	}
	if row == nil && b != nil && b.outerRow == nil {
		return nil, fmt.Errorf("sql: column reference %q not valid in this context", bare)
	}
	return nil, fmt.Errorf("sql: no such column: %s", bare)
}

func lookupRowKey(row api.Row, alias, bare string) (any, bool) {
	if row == nil {
		return nil, false
	}
	// exact qualified, then case-insensitive qualified
	if v, ok := row[alias+"."+bare]; ok {
		return v, true
	}
	for k, v := range row {
		if strings.EqualFold(k, alias+"."+bare) {
			return v, true
		}
	}
	return nil, false
}

func keywordValue(name string) (any, bool, error) {
	switch strings.ToLower(name) {
	case "current_timestamp":
		return time.Now().UTC(), true, nil
	case "current_date":
		return time.Now().UTC().Format("2006-01-02"), true, nil
	case "current_time":
		return time.Now().UTC().Format("15:04:05"), true, nil
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	}
	return nil, false, nil
}

// literalValue converts a parsed literal token into a Go value.
func literalValue(lit *ast.Literal) (any, error) {
	raw := string(lit.Raw)
	switch lit.Kind {
	case lexer.STRING:
		return unquoteSQLString(raw), nil
	case lexer.INT:
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return n, nil
		}
		// Too big for int64: exact decimal instead of lossy float.
		return ParseDecimal(raw)
	case lexer.FLOAT:
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("sql: invalid float literal %q", raw)
		}
		return f, nil
	case lexer.HEXLIT:
		// x'01ff' blob or 0x1F integer
		if len(raw) >= 2 && (raw[0] == 'x' || raw[0] == 'X') && raw[1] == '\'' {
			inner := strings.TrimSuffix(raw[2:], "'")
			if len(inner)%2 == 1 {
				inner = "0" + inner
			}
			b, err := hex.DecodeString(inner)
			if err != nil {
				return nil, fmt.Errorf("sql: invalid hex literal %q", raw)
			}
			return b, nil
		}
		if n, err := strconv.ParseInt(raw, 0, 64); err == nil {
			return n, nil
		}
		return nil, fmt.Errorf("sql: invalid hex literal %q", raw)
	case lexer.BITLIT:
		inner := raw
		if len(inner) >= 2 && inner[1] == '\'' {
			inner = strings.TrimSuffix(inner[2:], "'")
		}
		var n int64
		for _, c := range inner {
			n <<= 1
			if c == '1' {
				n |= 1
			} else if c != '0' {
				return nil, fmt.Errorf("sql: invalid bit literal %q", raw)
			}
		}
		return n, nil
	default:
		switch strings.ToUpper(raw) {
		case "TRUE":
			return true, nil
		case "FALSE":
			return false, nil
		}
		return raw, nil
	}
}

func unquoteSQLString(raw string) string {
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		raw = raw[1 : len(raw)-1]
	}
	return strings.ReplaceAll(raw, "''", "'")
}

// evalValue evaluates any expression to a value. Boolean expressions
// yield bool or nil (UNKNOWN).
func evalValue(ctx context.Context, expr ast.Expr, row api.Row, b *binder) (any, error) {
	if b == nil {
		b = sessBinder(ctx)
	}
	if b.sess == nil {
		b.sess = sessFrom(ctx)
	}
	switch e := expr.(type) {
	case nil:
		return nil, nil
	case *ast.Literal:
		return literalValue(e)
	case *ast.NullLit:
		return nil, nil
	case *ast.Param:
		if b.sess == nil {
			return nil, fmt.Errorf("sql: placeholder %q evaluated without a session", string(e.Raw))
		}
		return b.sess.paramValue(e)
	case *ast.Ident, *ast.QualifiedIdent:
		return resolveColumn(expr, row, b)
	case *ast.BinaryExpr:
		return evalBinary(ctx, e, row, b)
	case *ast.UnaryExpr:
		return evalUnary(ctx, e, row, b)
	case *ast.IsNullExpr:
		v, err := evalValue(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		isNull := v == nil
		if e.Not {
			return !isNull, nil
		}
		return isNull, nil
	case *ast.LikeExpr:
		return evalLike(ctx, e, row, b)
	case *ast.InExpr:
		return evalIn(ctx, e, row, b)
	case *ast.BetweenExpr:
		return evalBetween(ctx, e, row, b)
	case *ast.ExistsExpr:
		rs, err := evalSubquery(ctx, e.Subq, row, b)
		if err != nil {
			return nil, err
		}
		exists := len(rs.vals) > 0
		if e.Not {
			return !exists, nil
		}
		return exists, nil
	case *ast.SubqueryExpr:
		rs, err := evalSubquery(ctx, e.Subq, row, b)
		if err != nil {
			return nil, err
		}
		if len(rs.cols) != 1 {
			return nil, fmt.Errorf("sql: scalar subquery returns %d columns, expected 1", len(rs.cols))
		}
		if len(rs.vals) == 0 {
			return nil, nil
		}
		return rs.vals[0][0], nil
	case *ast.FuncCall:
		return evalFuncCall(ctx, e, row, b)
	case *ast.CaseExpr:
		return evalCase(ctx, e, row, b)
	case *ast.CastExpr:
		v, err := evalValue(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		typeName := ""
		if e.Type != nil {
			typeName = string(e.Type.Name)
			if e.Type.Precision > 0 {
				typeName += fmt.Sprintf("(%d,%d)", e.Type.Precision, e.Type.Scale)
			}
		}
		return castValue(v, typeName)
	case *ast.IntervalExpr:
		v, err := evalValue(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		n, _ := toInt64(arithOperand(v))
		unit := strings.ToUpper(string(e.Unit))
		switch unit {
		case "YEAR", "YEARS":
			return intervalValue{months: n * 12}, nil
		case "MONTH", "MONTHS":
			return intervalValue{months: n}, nil
		case "WEEK", "WEEKS":
			return intervalValue{dur: time.Duration(n) * 7 * 24 * time.Hour}, nil
		case "DAY", "DAYS":
			return intervalValue{dur: time.Duration(n) * 24 * time.Hour}, nil
		case "HOUR", "HOURS":
			return intervalValue{dur: time.Duration(n) * time.Hour}, nil
		case "MINUTE", "MINUTES":
			return intervalValue{dur: time.Duration(n) * time.Minute}, nil
		case "SECOND", "SECONDS":
			return intervalValue{dur: time.Duration(n) * time.Second}, nil
		}
		return nil, fmt.Errorf("sql: unsupported INTERVAL unit %q", unit)
	case *ast.StarExpr:
		return nil, fmt.Errorf("sql: * is not a value expression")
	case *ast.NamedArg:
		return nil, fmt.Errorf("sql: named function arguments are not supported")
	default:
		return nil, fmt.Errorf("sql: unsupported expression %T", expr)
	}
}

func evalSubquery(ctx context.Context, sub *ast.SelectStmt, row api.Row, b *binder) (*resultSet, error) {
	sess := b.sess
	if sess != nil {
		if sess.depth > 64 {
			return nil, fmt.Errorf("sql: subquery nesting too deep")
		}
		sess.depth++
		defer func() { sess.depth-- }()
	}
	kv := sessKV(ctx, b)
	return selectResultOuter(ctx, kv, sub, row, b.scope)
}

func sessKV(ctx context.Context, b *binder) api.KVService {
	if b != nil && b.sess != nil {
		return b.sess.kv
	}
	if sess := sessFrom(ctx); sess != nil {
		return sess.kv
	}
	return nil
}

// evalBool: (value, known, err). UNKNOWN = known false.
func evalBool(ctx context.Context, expr ast.Expr, row api.Row, b *binder) (bool, bool, error) {
	v, err := evalValue(ctx, expr, row, b)
	if err != nil {
		return false, false, err
	}
	v, _ = unwrapCollated(v)
	val, known := truthValue(v)
	return val, known, nil
}

// evalExpr is the WHERE-clause form: only TRUE matches.
func evalExpr(ctx context.Context, kv api.KVService, expr ast.Expr, row api.Row, b *binder) (bool, error) {
	if b == nil {
		b = sessBinder(ctx)
	}
	val, known, err := evalBool(ctx, expr, row, b)
	return known && val, err
}

func evalUnary(ctx context.Context, e *ast.UnaryExpr, row api.Row, b *binder) (any, error) {
	switch e.Op {
	case lexer.NOT:
		val, known, err := evalBool(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		if !known {
			return nil, nil
		}
		return !val, nil
	case lexer.MINUS:
		v, err := evalValue(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		return negate(v)
	case lexer.PLUS:
		v, err := evalValue(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		if v == nil {
			return nil, nil
		}
		return arithOperand(v), nil
	case lexer.TILDE:
		v, err := evalValue(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		if v == nil {
			return nil, nil
		}
		n, _ := toInt64(arithOperand(v))
		return ^n, nil
	}
	if e.Op == lexer.NOT {
		val, known, err := evalBool(ctx, e.Expr, row, b)
		if err != nil {
			return nil, err
		}
		if !known {
			return nil, nil
		}
		return !val, nil
	}
	return nil, fmt.Errorf("sql: unsupported unary operator %v", e.Op)
}

func evalBinary(ctx context.Context, e *ast.BinaryExpr, row api.Row, b *binder) (any, error) {
	switch e.Op {
	case lexer.AND:
		lv, lk, err := evalBool(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		if lk && !lv {
			return false, nil // FALSE AND anything = FALSE
		}
		rv, rk, err := evalBool(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		if rk && !rv {
			return false, nil
		}
		if lk && rk {
			return true, nil
		}
		return nil, nil // UNKNOWN
	case lexer.OR:
		lv, lk, err := evalBool(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		if lk && lv {
			return true, nil
		}
		rv, rk, err := evalBool(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		if rk && rv {
			return true, nil
		}
		if lk && rk {
			return false, nil
		}
		return nil, nil
	case lexer.EQ, lexer.NEQ, lexer.LT, lexer.GT, lexer.LTE, lexer.GTE:
		return evalComparison(ctx, e, row, b)
	case lexer.PLUS, lexer.MINUS, lexer.STAR, lexer.SLASH, lexer.PERCENT:
		lv, err := evalValue(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		rv, err := evalValue(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		lv, _ = unwrapCollated(lv)
		rv, _ = unwrapCollated(rv)
		op := map[lexer.TokenType]string{
			lexer.PLUS: "+", lexer.MINUS: "-", lexer.STAR: "*", lexer.SLASH: "/", lexer.PERCENT: "%",
		}[e.Op]
		if li, ok := lv.(intervalValue); ok {
			return intervalArith(op, li, rv, false)
		}
		if ri, ok := rv.(intervalValue); ok {
			return intervalArith(op, ri, lv, true)
		}
		return arithOp(op, lv, rv)
	case lexer.DBAR: // ||
		lv, err := evalValue(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		rv, err := evalValue(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		lv, _ = unwrapCollated(lv)
		rv, _ = unwrapCollated(rv)
		if lv == nil || rv == nil {
			return nil, nil
		}
		ls, _ := textForm(lv)
		rs, _ := textForm(rv)
		return ls + rs, nil
	case lexer.LSHIFT, lexer.RSHIFT, lexer.AMPERSAND, lexer.PIPE, lexer.CARET:
		lv, err := evalValue(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		rv, err := evalValue(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		lv, _ = unwrapCollated(lv)
		rv, _ = unwrapCollated(rv)
		if lv == nil || rv == nil {
			return nil, nil
		}
		li, _ := toInt64(arithOperand(lv))
		ri, _ := toInt64(arithOperand(rv))
		switch e.Op {
		case lexer.LSHIFT:
			return li << uint(ri), nil
		case lexer.RSHIFT:
			return li >> uint(ri), nil
		case lexer.AMPERSAND:
			return li & ri, nil
		case lexer.PIPE:
			return li | ri, nil
		case lexer.CARET:
			// SQLite ^ is not xor (no such op); PG ^ is power. Use power
			// for non-integers, xor would surprise. Documented: power.
			return powFunc(ctx, []any{lv, rv})
		}
	case lexer.ARROW, lexer.DARROW2: // -> , ->>
		lv, err := evalValue(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		rv, err := evalValue(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		lv, _ = unwrapCollated(lv)
		if lv == nil || rv == nil {
			return nil, nil
		}
		jv, err := toJSONValue(lv)
		if err != nil {
			return nil, err
		}
		var key string
		if s, ok := rv.(string); ok {
			key = s
		} else if n, ok := toInt64(rv); ok {
			key = strconv.FormatInt(n, 10)
			if arr, ok := jv.V.([]any); ok {
				if n < 0 || n >= int64(len(arr)) {
					return nil, nil
				}
				out := wrapJSONScalar(arr[n])
				if e.Op == lexer.DARROW2 {
					s, _ := textForm(out)
					return s, nil
				}
				return out, nil
			}
			return nil, nil
		}
		m, ok := jv.V.(map[string]any)
		if !ok {
			return nil, nil
		}
		out, present := m[key]
		if !present {
			return nil, nil
		}
		out = wrapJSONScalar(out)
		if e.Op == lexer.DARROW2 {
			s, _ := textForm(out)
			return s, nil
		}
		return out, nil
	case lexer.IS:
		lv, err := evalValue(ctx, e.Left, row, b)
		if err != nil {
			return nil, err
		}
		rv, err := evalValue(ctx, e.Right, row, b)
		if err != nil {
			return nil, err
		}
		lv, _ = unwrapCollated(lv)
		rv, _ = unwrapCollated(rv)
		if lv == nil || rv == nil {
			return lv == nil && rv == nil, nil
		}
		return valuesEqual(lv, rv), nil
	}
	return nil, fmt.Errorf("sql: unsupported operator %v", e.Op)
}

func intervalArith(op string, iv intervalValue, other any, intervalOnRight bool) (any, error) {
	if other == nil {
		return nil, nil
	}
	tm, ok := toTime(other)
	if !ok {
		return nil, fmt.Errorf("sql: INTERVAL arithmetic requires a timestamp")
	}
	sign := int64(1)
	if op == "-" && !intervalOnRight {
		return nil, fmt.Errorf("sql: INTERVAL - timestamp is not supported")
	}
	if op == "-" {
		sign = -1
	} else if op != "+" {
		return nil, fmt.Errorf("sql: unsupported INTERVAL operator %q", op)
	}
	return tm.AddDate(0, int(sign*iv.months), 0).Add(time.Duration(sign) * iv.dur), nil
}

// columnAffinityOf returns the affinity + collation of a column-ref side.
func columnAffinityOf(expr ast.Expr, b *binder) (affinity, string, bool) {
	bare, qualified, ok := columnRef(expr)
	if !ok || b == nil {
		return affNone, "", false
	}
	alias := ""
	if qualified != "" {
		alias = qualified[:len(qualified)-len(bare)-1]
	}
	if ci, found := lookupInScope(b.scope, bare, alias); found {
		return affinityOf(ci.typeName), ci.collation, true
	}
	if ci, found := lookupInScope(b.outerScope, bare, alias); found {
		return affinityOf(ci.typeName), ci.collation, true
	}
	return affNone, "", false
}

func evalComparison(ctx context.Context, e *ast.BinaryExpr, row api.Row, b *binder) (any, error) {
	lv, err := evalValue(ctx, e.Left, row, b)
	if err != nil {
		return nil, err
	}
	rv, err := evalValue(ctx, e.Right, row, b)
	if err != nil {
		return nil, err
	}
	lv, lcoll := unwrapCollated(lv)
	rv, rcoll := unwrapCollated(rv)
	// Affinity: if one side is a column, convert the other side.
	if aff, coll, ok := columnAffinityOf(e.Left, b); ok {
		rv = applyAffinity(rv, aff)
		if lcoll == "" {
			lcoll = coll
		}
	} else if aff, coll, ok := columnAffinityOf(e.Right, b); ok {
		lv = applyAffinity(lv, aff)
		if rcoll == "" {
			rcoll = coll
		}
	}
	collName := lcoll
	if collName == "" {
		collName = rcoll
	}
	var collFn func(string, string) int
	if collName != "" && b.sess != nil && b.sess.eng != nil {
		fn, ok := b.sess.eng.collation(collName)
		if !ok {
			return nil, fmt.Errorf("sql: unknown collation %q", collName)
		}
		collFn = fn
	}
	cmp, known := compareWithCollation(lv, rv, collFn)
	if !known {
		return nil, nil // UNKNOWN
	}
	switch e.Op {
	case lexer.EQ:
		return cmp == 0, nil
	case lexer.NEQ:
		return cmp != 0, nil
	case lexer.LT:
		return cmp < 0, nil
	case lexer.GT:
		return cmp > 0, nil
	case lexer.LTE:
		return cmp <= 0, nil
	case lexer.GTE:
		return cmp >= 0, nil
	}
	return nil, nil
}

func evalLike(ctx context.Context, e *ast.LikeExpr, row api.Row, b *binder) (any, error) {
	v, err := evalValue(ctx, e.Expr, row, b)
	if err != nil {
		return nil, err
	}
	p, err := evalValue(ctx, e.Pattern, row, b)
	if err != nil {
		return nil, err
	}
	v, _ = unwrapCollated(v)
	p, _ = unwrapCollated(p)
	if v == nil || p == nil {
		return nil, nil
	}
	escape := byte(0)
	if e.Escape != nil {
		ev, err := evalValue(ctx, e.Escape, row, b)
		if err != nil {
			return nil, err
		}
		if ev == nil {
			return nil, nil
		}
		es, _ := textForm(ev)
		if len(es) != 1 {
			return nil, fmt.Errorf("sql: ESCAPE must be a single character")
		}
		escape = es[0]
	}
	s, _ := textForm(v)
	pat, _ := textForm(p)
	matched := sqlLikeMatch(s, pat, escape)
	if e.Not {
		return !matched, nil
	}
	return matched, nil
}

// sqlLikeMatch: % any run, _ one char, escape quotes the next char.
// ASCII case-insensitive (SQLite LIKE).
func sqlLikeMatch(s, pattern string, escape byte) bool {
	sr := []rune(foldASCII(s))
	pr := []rune(foldASCII(pattern))
	// tokenize pattern into (kind, rune): 0 literal, 1 any-one, 2 any-run
	type ptok struct {
		kind int
		r    rune
	}
	var toks []ptok
	for i := 0; i < len(pr); i++ {
		c := pr[i]
		if escape != 0 && c == rune(escape) && i+1 < len(pr) {
			i++
			toks = append(toks, ptok{0, pr[i]})
			continue
		}
		switch c {
		case '%':
			toks = append(toks, ptok{2, 0})
		case '_':
			toks = append(toks, ptok{1, 0})
		default:
			toks = append(toks, ptok{0, c})
		}
	}
	// DP
	n, m := len(sr), len(toks)
	dp := make([][]bool, n+1)
	for i := range dp {
		dp[i] = make([]bool, m+1)
	}
	dp[0][0] = true
	for j := 1; j <= m; j++ {
		if toks[j-1].kind == 2 {
			dp[0][j] = dp[0][j-1]
		}
	}
	for i := 1; i <= n; i++ {
		for j := 1; j <= m; j++ {
			switch toks[j-1].kind {
			case 2:
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			case 1:
				dp[i][j] = dp[i-1][j-1]
			default:
				dp[i][j] = dp[i-1][j-1] && sr[i-1] == toks[j-1].r
			}
		}
	}
	return dp[n][m]
}

func evalIn(ctx context.Context, e *ast.InExpr, row api.Row, b *binder) (any, error) {
	v, err := evalValue(ctx, e.Expr, row, b)
	if err != nil {
		return nil, err
	}
	v, _ = unwrapCollated(v)
	aff, _, hasAff := columnAffinityOf(e.Expr, b)
	var list []any
	if e.Subq != nil {
		rs, err := evalSubquery(ctx, e.Subq, row, b)
		if err != nil {
			return nil, err
		}
		if len(rs.cols) != 1 {
			return nil, fmt.Errorf("sql: IN subquery returns %d columns, expected 1", len(rs.cols))
		}
		for _, vals := range rs.vals {
			list = append(list, vals[0])
		}
	} else {
		for _, item := range e.List {
			iv, err := evalValue(ctx, item, row, b)
			if err != nil {
				return nil, err
			}
			iv, _ = unwrapCollated(iv)
			list = append(list, iv)
		}
	}
	if v == nil {
		return nil, nil // NULL IN (...) is UNKNOWN (even empty list: SQLite returns NULL? empty -> false for IN, true NOT IN handled below)
	}
	found := false
	sawNull := false
	for _, iv := range list {
		if iv == nil {
			sawNull = true
			continue
		}
		candidate := iv
		if hasAff {
			candidate = applyAffinity(candidate, aff)
		}
		if valuesEqual(v, candidate) {
			found = true
			break
		}
	}
	if found {
		return !e.Not, nil
	}
	if sawNull {
		return nil, nil // UNKNOWN — NOT IN with NULL never matches
	}
	return e.Not, nil
}

func evalBetween(ctx context.Context, e *ast.BetweenExpr, row api.Row, b *binder) (any, error) {
	// v BETWEEN lo AND hi  ==  v >= lo AND v <= hi (3VL)
	ge := &ast.BinaryExpr{Left: e.Expr, Right: e.Lo, Op: lexer.GTE}
	le := &ast.BinaryExpr{Left: e.Expr, Right: e.Hi, Op: lexer.LTE}
	and := &ast.BinaryExpr{Left: ge, Right: le, Op: lexer.AND}
	v, err := evalValue(ctx, and, row, b)
	if err != nil {
		return nil, err
	}
	if e.Not {
		if v == nil {
			return nil, nil
		}
		return !v.(bool), nil
	}
	return v, nil
}

func evalCase(ctx context.Context, e *ast.CaseExpr, row api.Row, b *binder) (any, error) {
	var operand any
	hasOperand := e.Operand != nil
	if hasOperand {
		v, err := evalValue(ctx, e.Operand, row, b)
		if err != nil {
			return nil, err
		}
		operand, _ = unwrapCollated(v)
	}
	for _, w := range e.Whens {
		cond, err := evalValue(ctx, w.Cond, row, b)
		if err != nil {
			return nil, err
		}
		cond, _ = unwrapCollated(cond)
		matched := false
		if hasOperand {
			if operand != nil && cond != nil {
				aff, _, hasAff := columnAffinityOf(e.Operand, b)
				c := cond
				if hasAff {
					c = applyAffinity(c, aff)
				}
				matched = valuesEqual(operand, c)
			}
		} else {
			val, known := truthValue(cond)
			matched = known && val
		}
		if matched {
			return evalValue(ctx, w.Result, row, b)
		}
	}
	if e.Else != nil {
		return evalValue(ctx, e.Else, row, b)
	}
	return nil, nil
}

func evalFuncCall(ctx context.Context, e *ast.FuncCall, row api.Row, b *binder) (any, error) {
	name := qualifiedName(e.Name)
	lower := strings.ToLower(name)
	if lower == "__velocity_collate" {
		if len(e.Args) != 2 {
			return nil, fmt.Errorf("sql: malformed COLLATE")
		}
		v, err := evalValue(ctx, e.Args[0], row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		collName, _ := evalValue(ctx, e.Args[1], row, b)
		cs, _ := collName.(string)
		if b.sess != nil && b.sess.eng != nil {
			if _, ok := b.sess.eng.collation(cs); !ok {
				return nil, fmt.Errorf("sql: unknown collation %q", cs)
			}
		}
		return collatedValue{v: v, collation: cs}, nil
	}
	if e.Over != nil {
		if b.windowVals != nil {
			if v, ok := b.windowVals[e]; ok {
				return v, nil
			}
		}
		return nil, fmt.Errorf("sql: window function %s evaluated outside window context", name)
	}
	eng := (*Engine)(nil)
	if b.sess != nil {
		eng = b.sess.eng
	}
	isAgg := isAggCall(lower, len(e.Args), eng)
	if isAgg {
		if b.agg == nil {
			return nil, fmt.Errorf("sql: aggregate function %s not allowed here", name)
		}
		return computeAggregateCall(ctx, e, b)
	}
	if e.Filter != nil {
		return nil, fmt.Errorf("sql: FILTER is only valid on aggregate functions")
	}
	if e.Distinct {
		return nil, fmt.Errorf("sql: DISTINCT is only valid on aggregate functions")
	}
	if e.Star {
		return nil, fmt.Errorf("sql: %s(*) is not valid", name)
	}
	args := make([]any, len(e.Args))
	for i, a := range e.Args {
		v, err := evalValue(ctx, a, row, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		args[i] = v
	}
	if (lower == "min" || lower == "max") && len(args) != 1 {
		if len(args) == 0 {
			return nil, fmt.Errorf("sql: %s expects at least one argument", lower)
		}
		best := args[0]
		if best == nil {
			return nil, nil
		}
		for _, a := range args[1:] {
			if a == nil {
				return nil, nil
			}
			cmp, _ := compareValues(a, best)
			if (lower == "min" && cmp < 0) || (lower == "max" && cmp > 0) {
				best = a
			}
		}
		return best, nil
	}
	if eng != nil {
		if fn, ok := eng.scalarFunc(lower); ok {
			out, err := fn(ctx, args)
			if err != nil {
				return nil, err
			}
			if out == nil {
				return nil, nil
			}
			return normalizeArg(out)
		}
	}
	return nil, fmt.Errorf("sql: no such function: %s", name)
}

// isAggCall: min/max with != 1 argument is the scalar form (SQLite).
func isAggCall(name string, argc int, eng *Engine) bool {
	if (name == "min" || name == "max") && argc != 1 {
		return false
	}
	return isBuiltinAggregate(name) || (eng != nil && eng.isAggregateName(name))
}

func isBuiltinAggregate(name string) bool {
	switch strings.ToLower(name) {
	case "count", "sum", "avg", "min", "max", "total", "group_concat", "string_agg",
		"bool_and", "bool_or", "every", "array_agg", "json_group_array", "json_group_object":
		return true
	}
	return false
}

// valueFromExpr evaluates a constant-ish expression (no row). Kept for
// LIMIT/default handling; full evaluator underneath.
func valueFromExpr(ctx context.Context, expr ast.Expr, b *binder) (any, error) {
	if b == nil {
		b = sessBinder(ctx)
	}
	v, err := evalValue(ctx, expr, nil, b)
	if err != nil {
		return nil, err
	}
	v, _ = unwrapCollated(v)
	return v, nil
}

// exprContainsAggregate / window detection for planning.
func exprContainsAggregate(expr ast.Expr, eng *Engine) bool {
	found := false
	walkExpr(expr, func(e ast.Expr) {
		if fc, ok := e.(*ast.FuncCall); ok && fc.Over == nil {
			name := strings.ToLower(qualifiedName(fc.Name))
			if isAggCall(name, len(fc.Args), eng) {
				found = true
			}
		}
	})
	return found
}

func exprContainsWindow(expr ast.Expr) bool {
	found := false
	walkExpr(expr, func(e ast.Expr) {
		if fc, ok := e.(*ast.FuncCall); ok && fc.Over != nil {
			found = true
		}
	})
	return found
}

func exprContainsSubquery(expr ast.Expr) bool {
	found := false
	walkExpr(expr, func(e ast.Expr) {
		switch t := e.(type) {
		case *ast.SubqueryExpr, *ast.ExistsExpr:
			found = true
		case *ast.InExpr:
			if t.Subq != nil {
				found = true
			}
		}
	})
	return found
}

// walkExpr visits expr and children (not descending into subqueries).
func walkExpr(expr ast.Expr, fn func(ast.Expr)) {
	if expr == nil {
		return
	}
	fn(expr)
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		walkExpr(e.Left, fn)
		walkExpr(e.Right, fn)
	case *ast.UnaryExpr:
		walkExpr(e.Expr, fn)
	case *ast.IsNullExpr:
		walkExpr(e.Expr, fn)
	case *ast.LikeExpr:
		walkExpr(e.Expr, fn)
		walkExpr(e.Pattern, fn)
		walkExpr(e.Escape, fn)
	case *ast.BetweenExpr:
		walkExpr(e.Expr, fn)
		walkExpr(e.Lo, fn)
		walkExpr(e.Hi, fn)
	case *ast.InExpr:
		walkExpr(e.Expr, fn)
		for _, item := range e.List {
			walkExpr(item, fn)
		}
	case *ast.FuncCall:
		for _, a := range e.Args {
			walkExpr(a, fn)
		}
		walkExpr(e.Filter, fn)
		if e.Over != nil {
			for _, p := range e.Over.PartitionBy {
				walkExpr(p, fn)
			}
			for _, o := range e.Over.OrderBy {
				walkExpr(o.Expr, fn)
			}
		}
	case *ast.CaseExpr:
		walkExpr(e.Operand, fn)
		for _, w := range e.Whens {
			walkExpr(w.Cond, fn)
			walkExpr(w.Result, fn)
		}
		walkExpr(e.Else, fn)
	case *ast.CastExpr:
		walkExpr(e.Expr, fn)
	case *ast.IntervalExpr:
		walkExpr(e.Expr, fn)
	}
}

// validateExprColumns checks column references + function names against
// scope (and outerScope for correlation). allowAgg permits aggregates.
func validateExprColumns(ctx context.Context, expr ast.Expr, b *binder, allowAgg bool) error {
	if expr == nil {
		return nil
	}
	var firstErr error
	walkExpr(expr, func(e ast.Expr) {
		if firstErr != nil {
			return
		}
		switch t := e.(type) {
		case *ast.Ident, *ast.QualifiedIdent:
			bare, qualified, _ := columnRef(e)
			if qualified == "" && b != nil && b.aliases != nil {
				if _, isAlias := b.aliases[strings.ToLower(bare)]; isAlias {
					if _, isCol := lookupInScope(b.scope, bare, ""); !isCol {
						return
					}
				}
			}
			alias := ""
			if qualified != "" {
				alias = qualified[:len(qualified)-len(bare)-1]
			}
			if b == nil || (b.scope == nil && b.outerScope == nil) {
				return
			}
			if _, status := lookupInScopeStatus(b.scope, bare, alias); status == lookupFound {
				return
			} else if status == lookupAmbiguous {
				firstErr = fmt.Errorf("sql: ambiguous column name: %s", bare)
				return
			}
			if _, status := lookupInScopeStatus(b.outerScope, bare, alias); status == lookupFound {
				return
			} else if status == lookupAmbiguous {
				firstErr = fmt.Errorf("sql: ambiguous column name: %s", bare)
				return
			}
			if qualified == "" {
				if _, ok, _ := keywordValue(bare); ok {
					return
				}
			}
			if qualified != "" {
				firstErr = fmt.Errorf("sql: no such column: %s", qualified)
			} else {
				firstErr = fmt.Errorf("sql: no such column: %s", bare)
			}
		case *ast.FuncCall:
			name := strings.ToLower(qualifiedName(t.Name))
			if name == "__velocity_collate" {
				return
			}
			eng := (*Engine)(nil)
			if b != nil && b.sess != nil {
				eng = b.sess.eng
			}
			isAgg := isAggCall(name, len(t.Args), eng)
			isWindow := t.Over != nil || isWindowFuncName(name)
			if isAgg && !allowAgg && t.Over == nil {
				firstErr = fmt.Errorf("sql: aggregate function %s not allowed here", name)
				return
			}
			if isAgg || isWindow {
				return
			}
			if (name == "min" || name == "max") && len(t.Args) != 1 {
				return
			}
			if eng != nil {
				if _, ok := eng.scalarFunc(name); ok {
					return
				}
			}
			firstErr = fmt.Errorf("sql: no such function: %s", name)
		}
	})
	return firstErr
}

func isWindowFuncName(name string) bool {
	switch strings.ToLower(name) {
	case "row_number", "rank", "dense_rank", "ntile", "lag", "lead", "first_value", "last_value", "nth_value", "percent_rank", "cume_dist":
		return true
	}
	return false
}
