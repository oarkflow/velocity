package sql

// Per-engine registries: scalar/aggregate/table functions, collations,
// virtual tables, index methods, hooks, authorizer. Built-ins are
// registered through the same path as user functions.

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/oarkflow/velocity/v2/api"
)

type registries struct {
	scalar     map[string]api.SQLScalarFunc
	aggregate  map[string]api.SQLAggregateFunc
	tableFn    map[string]api.SQLTableFunc
	collation  map[string]api.SQLCollation
	vtab       map[string]api.SQLVirtualTable
	indexMeth  map[string]api.SQLIndexMethod
	hooks      []api.SQLHook
	authorizer api.SQLAuthorizer
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func regName(kind, name string) (string, error) {
	if !identRe.MatchString(name) {
		return "", fmt.Errorf("sql: invalid %s name %q", kind, name)
	}
	return strings.ToLower(name), nil
}

func (e *Engine) RegisterScalarFunc(name string, fn api.SQLScalarFunc) error {
	key, err := regName("function", name)
	if err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("sql: scalar function %q is nil", name)
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	if _, dup := e.reg.scalar[key]; dup {
		return fmt.Errorf("sql: function %q already registered", name)
	}
	if _, dup := e.reg.aggregate[key]; dup {
		return fmt.Errorf("sql: %q already registered as aggregate", name)
	}
	e.reg.scalar[key] = fn
	return nil
}

func (e *Engine) RegisterAggregateFunc(name string, fn api.SQLAggregateFunc) error {
	key, err := regName("aggregate", name)
	if err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("sql: aggregate %q is nil", name)
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	if _, dup := e.reg.aggregate[key]; dup {
		return fmt.Errorf("sql: aggregate %q already registered", name)
	}
	if _, dup := e.reg.scalar[key]; dup {
		return fmt.Errorf("sql: %q already registered as scalar function", name)
	}
	e.reg.aggregate[key] = fn
	return nil
}

func (e *Engine) RegisterTableFunc(name string, fn api.SQLTableFunc) error {
	key, err := regName("table function", name)
	if err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("sql: table function %q is nil", name)
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	if _, dup := e.reg.tableFn[key]; dup {
		return fmt.Errorf("sql: table function %q already registered", name)
	}
	e.reg.tableFn[key] = fn
	return nil
}

func (e *Engine) RegisterCollation(name string, fn api.SQLCollation) error {
	key, err := regName("collation", name)
	if err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("sql: collation %q is nil", name)
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	if _, dup := e.reg.collation[key]; dup {
		return fmt.Errorf("sql: collation %q already registered", name)
	}
	e.reg.collation[key] = fn
	return nil
}

func (e *Engine) RegisterVirtualTable(name string, vt api.SQLVirtualTable) error {
	key, err := regName("virtual table", name)
	if err != nil {
		return err
	}
	if vt == nil {
		return fmt.Errorf("sql: virtual table %q is nil", name)
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	if _, dup := e.reg.vtab[key]; dup {
		return fmt.Errorf("sql: virtual table %q already registered", name)
	}
	e.reg.vtab[key] = vt
	return nil
}

func (e *Engine) RegisterIndexMethod(name string, m api.SQLIndexMethod) error {
	key, err := regName("index method", name)
	if err != nil {
		return err
	}
	if m == nil {
		return fmt.Errorf("sql: index method %q is nil", name)
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	if _, dup := e.reg.indexMeth[key]; dup {
		return fmt.Errorf("sql: index method %q already registered", name)
	}
	e.reg.indexMeth[key] = m
	return nil
}

func (e *Engine) RegisterHook(fn api.SQLHook) {
	if fn == nil {
		return
	}
	e.regMu.Lock()
	defer e.regMu.Unlock()
	e.reg.hooks = append(e.reg.hooks, fn)
}

func (e *Engine) SetAuthorizer(fn api.SQLAuthorizer) {
	e.regMu.Lock()
	defer e.regMu.Unlock()
	e.reg.authorizer = fn
}

func (e *Engine) scalarFunc(name string) (api.SQLScalarFunc, bool) {
	e.regMu.RLock()
	defer e.regMu.RUnlock()
	fn, ok := e.reg.scalar[strings.ToLower(name)]
	return fn, ok
}
func (e *Engine) aggregateFunc(name string) (api.SQLAggregateFunc, bool) {
	e.regMu.RLock()
	defer e.regMu.RUnlock()
	fn, ok := e.reg.aggregate[strings.ToLower(name)]
	return fn, ok
}
func (e *Engine) isAggregateName(name string) bool {
	_, ok := e.aggregateFunc(name)
	return ok
}
func (e *Engine) tableFunc(name string) (api.SQLTableFunc, bool) {
	e.regMu.RLock()
	defer e.regMu.RUnlock()
	fn, ok := e.reg.tableFn[strings.ToLower(name)]
	return fn, ok
}
func (e *Engine) collation(name string) (api.SQLCollation, bool) {
	e.regMu.RLock()
	defer e.regMu.RUnlock()
	fn, ok := e.reg.collation[strings.ToLower(name)]
	return fn, ok
}
func (e *Engine) virtualTable(name string) (api.SQLVirtualTable, bool) {
	e.regMu.RLock()
	defer e.regMu.RUnlock()
	vt, ok := e.reg.vtab[strings.ToLower(name)]
	return vt, ok
}
func (e *Engine) indexMethod(name string) (api.SQLIndexMethod, bool) {
	e.regMu.RLock()
	defer e.regMu.RUnlock()
	m, ok := e.reg.indexMeth[strings.ToLower(name)]
	return m, ok
}

func (e *Engine) runHooks(ctx context.Context, ev api.SQLHookEvent) error {
	e.regMu.RLock()
	hooks := append([]api.SQLHook{}, e.reg.hooks...)
	e.regMu.RUnlock()
	for _, h := range hooks {
		if err := h(ctx, ev); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) authorize(ctx context.Context, action, table, column string) error {
	e.regMu.RLock()
	auth := e.reg.authorizer
	e.regMu.RUnlock()
	if auth == nil {
		return nil
	}
	return auth(ctx, action, table, column)
}

var _ api.SQLRegistry = (*Engine)(nil)

// ---- built-ins ----

func newRegistries() *registries {
	r := &registries{
		scalar:    map[string]api.SQLScalarFunc{},
		aggregate: map[string]api.SQLAggregateFunc{},
		tableFn:   map[string]api.SQLTableFunc{},
		collation: map[string]api.SQLCollation{},
		vtab:      map[string]api.SQLVirtualTable{},
		indexMeth: map[string]api.SQLIndexMethod{},
	}
	registerBuiltins(r)
	return r
}

func needArgs(name string, args []any, min, max int) error {
	if len(args) < min || (max >= 0 && len(args) > max) {
		if min == max {
			return fmt.Errorf("sql: %s expects %d argument(s), got %d", name, min, len(args))
		}
		return fmt.Errorf("sql: %s expects %d..%d arguments, got %d", name, min, max, len(args))
	}
	return nil
}

func registerBuiltins(r *registries) {
	s := r.scalar
	// String functions. NULL in -> NULL out unless noted.
	s["upper"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("upper", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		return strings.ToUpper(t), nil
	}
	s["lower"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("lower", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		return strings.ToLower(t), nil
	}
	s["length"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("length", a, 1, 1); err != nil {
			return nil, err
		}
		switch t := a[0].(type) {
		case nil:
			return nil, nil
		case []byte:
			return int64(len(t)), nil
		case string:
			return int64(runeLen(t)), nil
		default:
			txt, _ := textForm(a[0])
			return int64(runeLen(txt)), nil
		}
	}
	s["char_length"] = s["length"]
	s["character_length"] = s["length"]
	s["octet_length"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("octet_length", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		return int64(len(t)), nil
	}
	s["trim"] = trimFunc("trim", strings.TrimSpace)
	s["ltrim"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("ltrim", a, 1, 2); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		cut := " "
		if len(a) == 2 {
			if a[1] == nil {
				return nil, nil
			}
			cut, _ = textForm(a[1])
		}
		return strings.TrimLeft(t, cut), nil
	}
	s["rtrim"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("rtrim", a, 1, 2); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		cut := " "
		if len(a) == 2 {
			if a[1] == nil {
				return nil, nil
			}
			cut, _ = textForm(a[1])
		}
		return strings.TrimRight(t, cut), nil
	}
	s["substr"] = substrFunc
	s["substring"] = substrFunc
	s["concat"] = func(_ context.Context, a []any) (any, error) {
		var sb strings.Builder
		for _, v := range a {
			if v == nil {
				continue // MySQL CONCAT returns NULL; SQLite has none. PG concat skips NULL.
			}
			t, _ := textForm(v)
			sb.WriteString(t)
		}
		return sb.String(), nil
	}
	s["replace"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("replace", a, 3, 3); err != nil {
			return nil, err
		}
		for _, v := range a {
			if v == nil {
				return nil, nil
			}
		}
		t, _ := textForm(a[0])
		from, _ := textForm(a[1])
		to, _ := textForm(a[2])
		if from == "" {
			return t, nil
		}
		return strings.ReplaceAll(t, from, to), nil
	}
	s["instr"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("instr", a, 2, 2); err != nil {
			return nil, err
		}
		if a[0] == nil || a[1] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		sub, _ := textForm(a[1])
		idx := strings.Index(t, sub)
		if idx < 0 {
			return int64(0), nil
		}
		return int64(runeLen(t[:idx]) + 1), nil
	}
	s["left"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("left", a, 2, 2); err != nil {
			return nil, err
		}
		if a[0] == nil || a[1] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		n, _ := toInt64(arithOperand(a[1]))
		r := []rune(t)
		if n < 0 {
			n = 0
		}
		if n > int64(len(r)) {
			n = int64(len(r))
		}
		return string(r[:n]), nil
	}
	s["right"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("right", a, 2, 2); err != nil {
			return nil, err
		}
		if a[0] == nil || a[1] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		n, _ := toInt64(arithOperand(a[1]))
		r := []rune(t)
		if n < 0 {
			n = 0
		}
		if n > int64(len(r)) {
			n = int64(len(r))
		}
		return string(r[len(r)-int(n):]), nil
	}
	s["repeat"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("repeat", a, 2, 2); err != nil {
			return nil, err
		}
		if a[0] == nil || a[1] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		n, _ := toInt64(arithOperand(a[1]))
		if n <= 0 {
			return "", nil
		}
		if n > 100000 {
			return nil, fmt.Errorf("sql: repeat count too large")
		}
		return strings.Repeat(t, int(n)), nil
	}
	s["reverse"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("reverse", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		r := []rune(t)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		return string(r), nil
	}
	// Null handling
	s["coalesce"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("coalesce", a, 1, -1); err != nil {
			return nil, err
		}
		for _, v := range a {
			if v != nil {
				return v, nil
			}
		}
		return nil, nil
	}
	s["ifnull"] = s["coalesce"]
	s["nullif"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("nullif", a, 2, 2); err != nil {
			return nil, err
		}
		if valuesEqual(a[0], a[1]) {
			return nil, nil
		}
		return a[0], nil
	}
	// Math
	s["abs"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("abs", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		switch t := arithOperand(a[0]).(type) {
		case int64:
			if t == math.MinInt64 {
				return nil, fmt.Errorf("sql: integer overflow")
			}
			if t < 0 {
				return -t, nil
			}
			return t, nil
		case float64:
			return math.Abs(t), nil
		case Decimal:
			if t.Sign() < 0 {
				return t.Neg(), nil
			}
			return t, nil
		}
		return nil, nil
	}
	for name, fn := range map[string]func(float64) float64{
		"ceil": math.Ceil, "ceiling": math.Ceil, "floor": math.Floor,
		"sqrt": math.Sqrt, "exp": math.Exp, "ln": math.Log,
		"sin": math.Sin, "cos": math.Cos, "tan": math.Tan,
		"asin": math.Asin, "acos": math.Acos, "atan": math.Atan,
	} {
		fn := fn
		name := name
		s[name] = func(_ context.Context, a []any) (any, error) {
			if err := needArgs(name, a, 1, 1); err != nil {
				return nil, err
			}
			if a[0] == nil {
				return nil, nil
			}
			f, ok := numeric(arithOperand(a[0]))
			if !ok {
				return nil, nil
			}
			out := fn(f)
			if math.IsNaN(out) || math.IsInf(out, 0) {
				return nil, nil
			}
			return out, nil
		}
	}
	s["log"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("log", a, 1, 2); err != nil {
			return nil, err
		}
		for _, v := range a {
			if v == nil {
				return nil, nil
			}
		}
		if len(a) == 1 {
			f, _ := numeric(arithOperand(a[0]))
			out := math.Log10(f)
			if math.IsNaN(out) || math.IsInf(out, 0) {
				return nil, nil
			}
			return out, nil
		}
		base, _ := numeric(arithOperand(a[0]))
		f, _ := numeric(arithOperand(a[1]))
		out := math.Log(f) / math.Log(base)
		if math.IsNaN(out) || math.IsInf(out, 0) {
			return nil, nil
		}
		return out, nil
	}
	s["log10"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("log10", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		f, _ := numeric(arithOperand(a[0]))
		out := math.Log10(f)
		if math.IsNaN(out) || math.IsInf(out, 0) {
			return nil, nil
		}
		return out, nil
	}
	s["power"] = powFunc
	s["pow"] = powFunc
	s["mod"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("mod", a, 2, 2); err != nil {
			return nil, err
		}
		return arithOp("%", a[0], a[1])
	}
	s["round"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("round", a, 1, 2); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		digits := int64(0)
		if len(a) == 2 {
			if a[1] == nil {
				return nil, nil
			}
			digits, _ = toInt64(arithOperand(a[1]))
		}
		if d, ok := toDecimal(arithOperand(a[0])); ok {
			return decimalFromRat(d.rat(), int32(digits)), nil
		}
		return nil, nil
	}
	s["sign"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("sign", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		f, _ := numeric(arithOperand(a[0]))
		switch {
		case f > 0:
			return int64(1), nil
		case f < 0:
			return int64(-1), nil
		default:
			return int64(0), nil
		}
	}
	s["pi"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("pi", a, 0, 0); err != nil {
			return nil, err
		}
		return math.Pi, nil
	}
	// Type / conversion
	s["typeof"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("typeof", a, 1, 1); err != nil {
			return nil, err
		}
		switch a[0].(type) {
		case nil:
			return "null", nil
		case int64, int, bool:
			return "integer", nil
		case float64:
			return "real", nil
		case Decimal:
			return "decimal", nil
		case string, UUID, time.Time:
			return "text", nil
		case []byte:
			return "blob", nil
		case JSONValue:
			return "json", nil
		}
		return "text", nil
	}
	s["hex"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("hex", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		switch t := a[0].(type) {
		case []byte:
			return strings.ToUpper(fmt.Sprintf("%x", t)), nil
		case int64:
			return strings.ToUpper(strconv.FormatInt(t, 16)), nil
		default:
			txt, _ := textForm(a[0])
			return strings.ToUpper(fmt.Sprintf("%x", []byte(txt))), nil
		}
	}
	s["unhex"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("unhex", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		b, err := decodeHex(t)
		if err != nil {
			return nil, nil
		}
		return b, nil
	}
	// Date/time
	s["now"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("now", a, 0, 0); err != nil {
			return nil, err
		}
		return time.Now().UTC(), nil
	}
	s["current_timestamp"] = s["now"]
	s["current_date"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("current_date", a, 0, 0); err != nil {
			return nil, err
		}
		return time.Now().UTC().Format("2006-01-02"), nil
	}
	s["current_time"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("current_time", a, 0, 0); err != nil {
			return nil, err
		}
		return time.Now().UTC().Format("15:04:05"), nil
	}
	for _, part := range []string{"year", "month", "day", "hour", "minute", "second", "dow", "doy", "epoch"} {
		part := part
		s[part] = func(_ context.Context, a []any) (any, error) {
			if err := needArgs(part, a, 1, 1); err != nil {
				return nil, err
			}
			tm, ok := toTime(a[0])
			if !ok {
				return nil, nil
			}
			switch part {
			case "year":
				return int64(tm.Year()), nil
			case "month":
				return int64(tm.Month()), nil
			case "day":
				return int64(tm.Day()), nil
			case "hour":
				return int64(tm.Hour()), nil
			case "minute":
				return int64(tm.Minute()), nil
			case "second":
				return int64(tm.Second()), nil
			case "dow":
				return int64(tm.Weekday()), nil
			case "doy":
				return int64(tm.YearDay()), nil
			case "epoch":
				return tm.Unix(), nil
			}
			return nil, nil
		}
	}
	s["date"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("date", a, 1, 1); err != nil {
			return nil, err
		}
		tm, ok := toTime(a[0])
		if !ok {
			return nil, nil
		}
		return tm.Format("2006-01-02"), nil
	}
	s["time"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("time", a, 1, 1); err != nil {
			return nil, err
		}
		tm, ok := toTime(a[0])
		if !ok {
			return nil, nil
		}
		return tm.Format("15:04:05"), nil
	}
	s["datetime"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("datetime", a, 1, 1); err != nil {
			return nil, err
		}
		tm, ok := toTime(a[0])
		if !ok {
			return nil, nil
		}
		return tm.Format("2006-01-02 15:04:05"), nil
	}
	s["strftime"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("strftime", a, 2, 2); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		format, _ := textForm(a[0])
		tm, ok := toTime(a[1])
		if !ok {
			return nil, nil
		}
		return strftime(format, tm), nil
	}
	s["unixepoch"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("unixepoch", a, 0, 1); err != nil {
			return nil, err
		}
		if len(a) == 0 {
			return time.Now().Unix(), nil
		}
		tm, ok := toTime(a[0])
		if !ok {
			return nil, nil
		}
		return tm.Unix(), nil
	}
	// UUID / JSON
	s["gen_random_uuid"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("gen_random_uuid", a, 0, 0); err != nil {
			return nil, err
		}
		return NewUUID(), nil
	}
	s["uuid"] = s["gen_random_uuid"]
	s["json_extract"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("json_extract", a, 2, 2); err != nil {
			return nil, err
		}
		if a[0] == nil || a[1] == nil {
			return nil, nil
		}
		jv, err := toJSONValue(a[0])
		if err != nil {
			return nil, err
		}
		path, _ := textForm(a[1])
		return jsonExtract(jv.V, path), nil
	}
	s["json_type"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("json_type", a, 1, 2); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		jv, err := toJSONValue(a[0])
		if err != nil {
			return nil, nil
		}
		v := jv.V
		if len(a) == 2 {
			path, _ := textForm(a[1])
			v = jsonExtract(v, path)
			if v == nil {
				return nil, nil
			}
		}
		switch v.(type) {
		case nil:
			return "null", nil
		case bool:
			return "true", nil
		case int64:
			return "integer", nil
		case float64:
			return "real", nil
		case string:
			return "text", nil
		case []any:
			return "array", nil
		case map[string]any:
			return "object", nil
		}
		return "text", nil
	}
	s["json_valid"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("json_valid", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		_, err := toJSONValue(a[0])
		if err != nil {
			return int64(0), nil
		}
		return int64(1), nil
	}
	s["json"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("json", a, 1, 1); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		return toJSONValue(a[0])
	}
	// greatest/least (scalar, PG-style: NULL if any NULL)
	s["greatest"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("greatest", a, 1, -1); err != nil {
			return nil, err
		}
		var best any
		for _, v := range a {
			if v == nil {
				return nil, nil
			}
			if best == nil || mustCompare(v, best) > 0 {
				best = v
			}
		}
		return best, nil
	}
	s["least"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("least", a, 1, -1); err != nil {
			return nil, err
		}
		var best any
		for _, v := range a {
			if v == nil {
				return nil, nil
			}
			if best == nil || mustCompare(v, best) < 0 {
				best = v
			}
		}
		return best, nil
	}
	s["iif"] = func(_ context.Context, a []any) (any, error) {
		if err := needArgs("iif", a, 3, 3); err != nil {
			return nil, err
		}
		b, known := truthValue(a[0])
		if known && b {
			return a[1], nil
		}
		return a[2], nil
	}

	// Collations
	r.collation["binary"] = strings.Compare
	r.collation["nocase"] = func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	}
	r.collation["rtrim"] = func(a, b string) int {
		return strings.Compare(strings.TrimRight(a, " "), strings.TrimRight(b, " "))
	}

	// Table functions
	r.tableFn["generate_series"] = func(_ context.Context, a []any) ([]string, [][]any, error) {
		if err := needArgs("generate_series", a, 2, 3); err != nil {
			return nil, nil, err
		}
		start, ok1 := toInt64(arithOperand(a[0]))
		stop, ok2 := toInt64(arithOperand(a[1]))
		step := int64(1)
		if len(a) == 3 {
			step, _ = toInt64(arithOperand(a[2]))
		}
		if !ok1 || !ok2 || step == 0 {
			return nil, nil, fmt.Errorf("sql: generate_series requires integer bounds and non-zero step")
		}
		var rows [][]any
		for v := start; (step > 0 && v <= stop) || (step < 0 && v >= stop); v += step {
			rows = append(rows, []any{v})
			if len(rows) > 1000000 {
				return nil, nil, fmt.Errorf("sql: generate_series result too large")
			}
		}
		return []string{"generate_series"}, rows, nil
	}
}

func trimFunc(name string, f func(string) string) api.SQLScalarFunc {
	return func(_ context.Context, a []any) (any, error) {
		if err := needArgs(name, a, 1, 2); err != nil {
			return nil, err
		}
		if a[0] == nil {
			return nil, nil
		}
		t, _ := textForm(a[0])
		if len(a) == 2 {
			if a[1] == nil {
				return nil, nil
			}
			cut, _ := textForm(a[1])
			return strings.Trim(t, cut), nil
		}
		return f(t), nil
	}
}

func substrFunc(_ context.Context, a []any) (any, error) {
	if err := needArgs("substr", a, 2, 3); err != nil {
		return nil, err
	}
	for _, v := range a {
		if v == nil {
			return nil, nil
		}
	}
	t, _ := textForm(a[0])
	start, _ := toInt64(arithOperand(a[1]))
	r := []rune(t)
	// SQLite: 1-based; negative counts from end; 0 starts before first
	// char and consumes one length.
	var idx int64
	if start > 0 {
		idx = start - 1
	} else if start < 0 {
		idx = int64(len(r)) + start
	} else {
		idx = -1
	}
	length := int64(len(r))
	if len(a) == 3 {
		length, _ = toInt64(arithOperand(a[2]))
		if start == 0 {
			length--
		}
	}
	if length < 0 {
		// negative length: chars before start (SQLite)
		end := idx
		idx = idx + length
		length = -length
		if idx < 0 {
			length += idx
			idx = 0
		}
		if end > int64(len(r)) {
			end = int64(len(r))
		}
		if idx >= end || length <= 0 {
			return "", nil
		}
		return string(r[idx:end]), nil
	}
	if idx < 0 {
		length += idx
		idx = 0
	}
	if idx >= int64(len(r)) || length <= 0 {
		return "", nil
	}
	end := idx + length
	if end > int64(len(r)) {
		end = int64(len(r))
	}
	return string(r[idx:end]), nil
}

func powFunc(_ context.Context, a []any) (any, error) {
	if err := needArgs("power", a, 2, 2); err != nil {
		return nil, err
	}
	if a[0] == nil || a[1] == nil {
		return nil, nil
	}
	fa, _ := numeric(arithOperand(a[0]))
	fb, _ := numeric(arithOperand(a[1]))
	out := math.Pow(fa, fb)
	if math.IsNaN(out) || math.IsInf(out, 0) {
		return nil, nil
	}
	return out, nil
}

func decodeHex(s string) ([]byte, error) {
	if len(s)%2 == 1 {
		s = "0" + s
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		n, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(n)
	}
	return out, nil
}

func toTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case string:
		tm, err := parseTime(t)
		return tm, err == nil
	case int64:
		return time.Unix(t, 0).UTC(), true
	case float64:
		return time.Unix(int64(t), 0).UTC(), true
	}
	return time.Time{}, false
}

func strftime(format string, tm time.Time) string {
	repl := map[string]string{
		"%Y": fmt.Sprintf("%04d", tm.Year()), "%m": fmt.Sprintf("%02d", int(tm.Month())),
		"%d": fmt.Sprintf("%02d", tm.Day()), "%H": fmt.Sprintf("%02d", tm.Hour()),
		"%M": fmt.Sprintf("%02d", tm.Minute()), "%S": fmt.Sprintf("%02d", tm.Second()),
		"%j": fmt.Sprintf("%03d", tm.YearDay()), "%w": strconv.Itoa(int(tm.Weekday())),
		"%s": strconv.FormatInt(tm.Unix(), 10), "%%": "%",
		"%F": tm.Format("2006-01-02"), "%T": tm.Format("15:04:05"),
	}
	out := format
	// longest first to avoid %F/%T partial issues; simple sequential scan
	var sb strings.Builder
	for i := 0; i < len(out); i++ {
		if out[i] == '%' && i+1 < len(out) {
			if v, ok := repl[out[i:i+2]]; ok {
				sb.WriteString(v)
				i++
				continue
			}
		}
		sb.WriteByte(out[i])
	}
	return sb.String()
}

func toJSONValue(v any) (JSONValue, error) {
	switch t := v.(type) {
	case JSONValue:
		return t, nil
	case string:
		return ParseJSONValue(t)
	case []byte:
		return ParseJSONValue(string(t))
	default:
		return JSONValue{V: normalizeJSON(v)}, nil
	}
}

// jsonExtract supports $.a.b, $.a[0], $ alone.
func jsonExtract(v any, path string) any {
	if path == "$" || path == "" {
		return wrapJSONScalar(v)
	}
	if !strings.HasPrefix(path, "$") {
		return nil
	}
	rest := path[1:]
	cur := v
	for len(rest) > 0 {
		if rest[0] == '.' {
			rest = rest[1:]
			end := strings.IndexAny(rest, ".[")
			var key string
			if end < 0 {
				key, rest = rest, ""
			} else {
				key, rest = rest[:end], rest[end:]
			}
			m, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur, ok = m[key]
			if !ok {
				return nil
			}
		} else if rest[0] == '[' {
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return nil
			}
			n, err := strconv.Atoi(rest[1:end])
			if err != nil {
				return nil
			}
			arr, ok := cur.([]any)
			if !ok || n < 0 || n >= len(arr) {
				return nil
			}
			cur = arr[n]
			rest = rest[end+1:]
		} else {
			return nil
		}
	}
	return wrapJSONScalar(cur)
}

func wrapJSONScalar(v any) any {
	switch v.(type) {
	case map[string]any, []any:
		return JSONValue{V: v}
	}
	return v
}

func mustCompare(a, b any) int {
	cmp, _ := compareValues(a, b)
	return cmp
}

// titleCase helper kept for collation tests
func foldASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 128 {
			return unicode.ToLower(r)
		}
		return r
	}, s)
}

var _ = foldASCII
