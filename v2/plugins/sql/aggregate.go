package sql

// Aggregates: COUNT/SUM/AVG/MIN/MAX/TOTAL/GROUP_CONCAT/STRING_AGG/
// BOOL_AND/BOOL_OR/ARRAY_AGG/JSON_GROUP_* plus registered aggregates,
// with DISTINCT and FILTER (WHERE ...) honoured. SUM is exact: int64
// (overflow = error), Decimal when any input is decimal, float only when
// an input is float. SUM/AVG/MIN/MAX over no non-NULL input = NULL
// (TOTAL = 0.0). MIN/MAX work over any comparable type.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/oarkflow/sqlparser/ast"

	"github.com/oarkflow/velocity/v2/api"
)

// aggContext is the group being aggregated: rows + the binder template
// for evaluating aggregate arguments per row.
type aggContext struct {
	rows []api.Row
	base *binder
}

func computeAggregateCall(ctx context.Context, fc *ast.FuncCall, b *binder) (any, error) {
	name := strings.ToLower(qualifiedName(fc.Name))
	rows := b.agg.rows
	// FILTER (WHERE ...)
	if fc.Filter != nil {
		filtered := make([]api.Row, 0, len(rows))
		for _, row := range rows {
			val, known, err := evalBool(ctx, fc.Filter, row, b.agg.base)
			if err != nil {
				return nil, err
			}
			if known && val {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	// Evaluate argument tuples per row.
	var tuples [][]any
	if fc.Star {
		if name != "count" {
			return nil, fmt.Errorf("sql: %s(*) is not valid", name)
		}
		return int64(len(rows)), nil
	}
	for _, row := range rows {
		tuple := make([]any, len(fc.Args))
		for i, arg := range fc.Args {
			v, err := evalValue(ctx, arg, row, b.agg.base)
			if err != nil {
				return nil, err
			}
			v, _ = unwrapCollated(v)
			tuple[i] = v
		}
		tuples = append(tuples, tuple)
	}
	if fc.Distinct {
		seen := map[string]bool{}
		deduped := tuples[:0]
		// careful: tuples[:0] reuse is safe as we only shrink
		out := make([][]any, 0, len(tuples))
		for _, t := range tuples {
			k := rowKeyOf(t)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, t)
		}
		_ = deduped
		tuples = out
	}
	// Registered aggregate?
	if b.sess != nil && b.sess.eng != nil && !isBuiltinAggregate(name) {
		fn, ok := b.sess.eng.aggregateFunc(name)
		if !ok {
			return nil, fmt.Errorf("sql: no such aggregate function: %s", name)
		}
		state := fn.New()
		for _, t := range tuples {
			if err := fn.Step(state, t); err != nil {
				return nil, err
			}
		}
		out, err := fn.Final(state)
		if err != nil || out == nil {
			return out, err
		}
		return normalizeArg(out)
	}
	return computeBuiltinAggregate(name, fc, tuples)
}

func singleArgValues(name string, fc *ast.FuncCall, tuples [][]any) ([]any, error) {
	if len(fc.Args) != 1 {
		return nil, fmt.Errorf("sql: %s expects exactly one argument", strings.ToUpper(name))
	}
	vals := make([]any, 0, len(tuples))
	for _, t := range tuples {
		if t[0] != nil {
			vals = append(vals, t[0])
		}
	}
	return vals, nil
}

func computeBuiltinAggregate(name string, fc *ast.FuncCall, tuples [][]any) (any, error) {
	switch name {
	case "count":
		if len(fc.Args) != 1 {
			return nil, fmt.Errorf("sql: COUNT expects exactly one argument or *")
		}
		var n int64
		for _, t := range tuples {
			if t[0] != nil {
				n++
			}
		}
		return n, nil
	case "sum", "total":
		vals, err := singleArgValues(name, fc, tuples)
		if err != nil {
			return nil, err
		}
		if len(vals) == 0 {
			if name == "total" {
				return float64(0), nil
			}
			return nil, nil
		}
		return sumValues(vals, name == "total")
	case "avg":
		vals, err := singleArgValues(name, fc, tuples)
		if err != nil {
			return nil, err
		}
		if len(vals) == 0 {
			return nil, nil
		}
		var total float64
		for _, v := range vals {
			f, ok := numeric(arithOperand(v))
			if !ok {
				return nil, fmt.Errorf("sql: AVG over non-numeric value %v", v)
			}
			total += f
		}
		return total / float64(len(vals)), nil
	case "min", "max":
		// Scalar min/max with >1 args is handled as aggregate only in
		// aggregate context; SQLite min(a,b) is scalar. Here 1 arg.
		vals, err := singleArgValues(name, fc, tuples)
		if err != nil {
			return nil, err
		}
		if len(vals) == 0 {
			return nil, nil
		}
		best := vals[0]
		for _, v := range vals[1:] {
			cmp, _ := compareValues(v, best)
			if (name == "min" && cmp < 0) || (name == "max" && cmp > 0) {
				best = v
			}
		}
		return best, nil
	case "group_concat", "string_agg":
		if len(fc.Args) < 1 || len(fc.Args) > 2 {
			return nil, fmt.Errorf("sql: %s expects 1 or 2 arguments", strings.ToUpper(name))
		}
		sep := ","
		var parts []string
		for _, t := range tuples {
			if len(t) == 2 && t[1] != nil {
				sep, _ = textForm(t[1])
			}
			if t[0] == nil {
				continue
			}
			s, _ := textForm(t[0])
			parts = append(parts, s)
		}
		if len(parts) == 0 {
			return nil, nil
		}
		return strings.Join(parts, sep), nil
	case "bool_and", "every", "bool_or":
		vals, err := singleArgValues(name, fc, tuples)
		if err != nil {
			return nil, err
		}
		if len(vals) == 0 {
			return nil, nil
		}
		result := name != "bool_or"
		for _, v := range vals {
			bv, known := truthValue(v)
			if !known {
				continue
			}
			if name == "bool_or" {
				result = result || bv
			} else {
				result = result && bv
			}
		}
		return result, nil
	case "array_agg", "json_group_array":
		vals := make([]any, 0, len(tuples))
		for _, t := range tuples {
			vals = append(vals, jsonableValue(t[0]))
		}
		return JSONValue{V: vals}, nil
	case "json_group_object":
		if len(fc.Args) != 2 {
			return nil, fmt.Errorf("sql: JSON_GROUP_OBJECT expects 2 arguments")
		}
		obj := map[string]any{}
		for _, t := range tuples {
			k, _ := textForm(t[0])
			obj[k] = jsonableValue(t[1])
		}
		return JSONValue{V: obj}, nil
	}
	return nil, fmt.Errorf("sql: unsupported aggregate function %s", name)
}

func jsonableValue(v any) any {
	switch t := v.(type) {
	case Decimal:
		if iv, ok := t.Int64(); ok {
			return iv
		}
		return t.Float64()
	case JSONValue:
		return t.V
	case []byte:
		return string(t)
	default:
		// time/uuid via text
		if _, isStr := v.(string); !isStr && v != nil {
			switch v.(type) {
			case int64, float64, bool:
				return v
			}
			s, _ := textForm(v)
			return s
		}
		return v
	}
}

// sumValues: exact int64 / Decimal / float promotion. Non-numeric text
// is an error (SQLite silently treats it as 0 — silently wrong).
func sumValues(vals []any, forceFloat bool) (any, error) {
	hasFloat, hasDecimal := forceFloat, false
	for _, v := range vals {
		switch arithOperand(v).(type) {
		case float64:
			hasFloat = true
		case Decimal:
			hasDecimal = true
		case int64:
		default:
			return nil, fmt.Errorf("sql: SUM over non-numeric value %v", v)
		}
	}
	if hasFloat {
		var total float64
		for _, v := range vals {
			f, _ := numeric(arithOperand(v))
			total += f
		}
		return total, nil
	}
	if hasDecimal {
		total := DecimalFromInt64(0)
		for _, v := range vals {
			d, _ := toDecimal(arithOperand(v))
			total = total.Add(d)
		}
		return total, nil
	}
	var total int64
	for _, v := range vals {
		n, _ := toInt64(arithOperand(v))
		if (n > 0 && total > math.MaxInt64-n) || (n < 0 && total < math.MinInt64-n) {
			return nil, fmt.Errorf("sql: integer overflow in SUM")
		}
		total += n
	}
	return total, nil
}

// defaultAggName renders COUNT(*) / SUM(amount) output names.
func defaultAggName(fn string, fc *ast.FuncCall) string {
	inner := "*"
	if !fc.Star && len(fc.Args) >= 1 {
		if n, ok := columnName(fc.Args[0]); ok {
			inner = n
		} else {
			inner = exprText(fc.Args[0])
		}
	}
	return strings.ToUpper(fn) + "(" + inner + ")"
}

// exprText renders a short output-column name for an expression.
func exprText(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Unquoted
	case *ast.QualifiedIdent:
		return qualifiedName(t)
	case *ast.Literal:
		return string(t.Raw)
	case *ast.NullLit:
		return "NULL"
	case *ast.Param:
		return string(t.Raw)
	case *ast.FuncCall:
		name := qualifiedName(t.Name)
		if t.Star {
			return strings.ToUpper(name) + "(*)"
		}
		parts := make([]string, len(t.Args))
		for i, a := range t.Args {
			parts[i] = exprText(a)
		}
		return strings.ToUpper(name) + "(" + strings.Join(parts, ",") + ")"
	case *ast.BinaryExpr:
		return exprText(t.Left) + t.Op.String() + exprText(t.Right)
	case *ast.UnaryExpr:
		return t.Op.String() + exprText(t.Expr)
	case *ast.CastExpr:
		typeName := ""
		if t.Type != nil {
			typeName = string(t.Type.Name)
		}
		return "CAST(" + exprText(t.Expr) + " AS " + typeName + ")"
	case *ast.CaseExpr:
		return "CASE"
	case *ast.IsNullExpr:
		return exprText(t.Expr) + " IS NULL"
	default:
		return fmt.Sprintf("%T", e)
	}
}

// sortValues is a helper for window/aggregate ordering.
func sortValues(vals []any) {
	sort.SliceStable(vals, func(i, j int) bool {
		cmp, _ := compareValues(vals[i], vals[j])
		return cmp < 0
	})
}

var _ = json.Marshal
