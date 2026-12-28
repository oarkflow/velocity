package sql

// Typed SQL values.
//
// The engine's value set is: nil (NULL), bool, int64 (exact — never routed
// through float64), float64, Decimal (exact, math/big backed), string,
// []byte (BLOB), time.Time, UUID, and JSONValue. Rows are stored as JSON
// in KV, but the declared column type disambiguates on read (see
// coerceForColumn): a DECIMAL column stores its canonical string form, a
// BLOB its base64 form, TIMESTAMP an RFC3339Nano string, UUID its
// canonical string, JSON a nested JSON value. Integral JSON numbers
// decode as int64 (rowdecode.go), so 9007199254740993 round-trips exactly.
//
// Comparison follows SQLite: NULL is unknown (three-valued logic lives in
// expr.go); otherwise values order NULL < numeric (bool counts as 0/1,
// int/float/decimal compare exactly) < text (incl. time/uuid/json by
// canonical text) < blob. A number never equals text unless column
// affinity converts one side first (applyAffinity).

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Decimal is an exact decimal: coeff * 10^-scale. The zero value is 0.
type Decimal struct {
	coeff *big.Int
	scale int32
}

func (d Decimal) c() *big.Int {
	if d.coeff == nil {
		return new(big.Int)
	}
	return d.coeff
}

// ParseDecimal parses an exact decimal literal ("-123.4500", "1e3").
func ParseDecimal(s string) (Decimal, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Decimal{}, fmt.Errorf("sql: empty decimal")
	}
	neg := false
	if s[0] == '+' || s[0] == '-' {
		neg = s[0] == '-'
		s = s[1:]
	}
	exp := 0
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		e, err := strconv.Atoi(s[i+1:])
		if err != nil {
			return Decimal{}, fmt.Errorf("sql: invalid decimal %q", s)
		}
		exp = e
		s = s[:i]
	}
	intPart, fracPart := s, ""
	if i := strings.IndexByte(s, '.'); i >= 0 {
		intPart, fracPart = s[:i], s[i+1:]
	}
	if intPart == "" && fracPart == "" {
		return Decimal{}, fmt.Errorf("sql: invalid decimal %q", s)
	}
	for _, r := range intPart + fracPart {
		if r < '0' || r > '9' {
			return Decimal{}, fmt.Errorf("sql: invalid decimal %q", s)
		}
	}
	digits := strings.TrimLeft(intPart+fracPart, "0")
	if digits == "" {
		digits = "0"
	}
	coeff, _ := new(big.Int).SetString(digits, 10)
	scale := int32(len(fracPart) - exp)
	if neg {
		coeff.Neg(coeff)
	}
	return Decimal{coeff: coeff, scale: scale}.normalize(), nil
}

func DecimalFromInt64(n int64) Decimal {
	return Decimal{coeff: big.NewInt(n), scale: 0}
}

func DecimalFromFloat(f float64) (Decimal, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return Decimal{}, fmt.Errorf("sql: cannot convert %v to decimal", f)
	}
	return ParseDecimal(strconv.FormatFloat(f, 'f', -1, 64))
}

// normalize strips trailing zeros (canonical form: 1.50 == 1.5).
func (d Decimal) normalize() Decimal {
	c := new(big.Int).Set(d.c())
	scale := d.scale
	if c.Sign() == 0 {
		return Decimal{coeff: c, scale: 0}
	}
	ten := big.NewInt(10)
	q, r := new(big.Int), new(big.Int)
	for scale > 0 {
		q.QuoRem(c, ten, r)
		if r.Sign() != 0 {
			break
		}
		c.Set(q)
		scale--
	}
	for scale < 0 {
		c.Mul(c, ten)
		scale++
	}
	return Decimal{coeff: c, scale: scale}
}

func (d Decimal) String() string {
	d = d.normalize()
	c := d.c()
	s := c.String()
	if d.scale == 0 {
		return s
	}
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	for int32(len(s)) <= d.scale {
		s = "0" + s
	}
	out := s[:len(s)-int(d.scale)] + "." + s[len(s)-int(d.scale):]
	if neg {
		out = "-" + out
	}
	return out
}

func (d Decimal) Float64() float64 {
	f, _ := strconv.ParseFloat(d.String(), 64)
	return f
}

func (d Decimal) rat() *big.Rat {
	r := new(big.Rat).SetInt(d.c())
	if d.scale > 0 {
		den := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(d.scale)), nil)
		r.Quo(r, new(big.Rat).SetInt(den))
	} else if d.scale < 0 {
		num := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(-d.scale)), nil)
		r.Mul(r, new(big.Rat).SetInt(num))
	}
	return r
}

func decimalFromRat(r *big.Rat, scale int32) Decimal {
	// coeff = round(r * 10^scale)
	scaled := new(big.Rat).Set(r)
	if scale > 0 {
		pow := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(scale)), nil)
		scaled.Mul(scaled, new(big.Rat).SetInt(pow))
	}
	num, den := scaled.Num(), scaled.Denom()
	q, rem := new(big.Int), new(big.Int)
	q.QuoRem(num, den, rem)
	// round half away from zero
	twice := new(big.Int).Lsh(new(big.Int).Abs(rem), 1)
	if twice.Cmp(den) >= 0 {
		if num.Sign() < 0 {
			q.Sub(q, big.NewInt(1))
		} else {
			q.Add(q, big.NewInt(1))
		}
	}
	return Decimal{coeff: q, scale: scale}.normalize()
}

func (d Decimal) aligned(o Decimal) (*big.Int, *big.Int, int32) {
	scale := d.scale
	if o.scale > scale {
		scale = o.scale
	}
	shift := func(x Decimal) *big.Int {
		c := new(big.Int).Set(x.c())
		if diff := scale - x.scale; diff > 0 {
			c.Mul(c, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(diff)), nil))
		}
		return c
	}
	return shift(d), shift(o), scale
}

func (d Decimal) Cmp(o Decimal) int {
	a, b, _ := d.aligned(o)
	return a.Cmp(b)
}
func (d Decimal) Add(o Decimal) Decimal {
	a, b, s := d.aligned(o)
	return Decimal{coeff: a.Add(a, b), scale: s}.normalize()
}
func (d Decimal) Sub(o Decimal) Decimal {
	a, b, s := d.aligned(o)
	return Decimal{coeff: a.Sub(a, b), scale: s}.normalize()
}
func (d Decimal) Mul(o Decimal) Decimal {
	return Decimal{coeff: new(big.Int).Mul(d.c(), o.c()), scale: d.scale + o.scale}.normalize()
}

// Div divides with result scale = max operand scales + 6 guard digits,
// rounded half away from zero, then normalized. Division by zero is
// handled by the caller (SQL NULL).
func (d Decimal) Div(o Decimal) Decimal {
	scale := d.scale
	if o.scale > scale {
		scale = o.scale
	}
	return decimalFromRat(new(big.Rat).Quo(d.rat(), o.rat()), scale+6)
}

func (d Decimal) Sign() int { return d.c().Sign() }
func (d Decimal) Neg() Decimal {
	return Decimal{coeff: new(big.Int).Neg(d.c()), scale: d.scale}
}

// Int64 returns the value if it is an exact int64.
func (d Decimal) Int64() (int64, bool) {
	n := d.normalize()
	if n.scale != 0 || !n.c().IsInt64() {
		return 0, false
	}
	return n.c().Int64(), true
}

func (d Decimal) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }
func (d *Decimal) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		// bare number
		s = string(b)
	}
	v, err := ParseDecimal(s)
	*d = v
	return err
}

// UUID is a canonical RFC 4122 UUID value.
type UUID [16]byte

func ParseUUID(s string) (UUID, error) {
	var u UUID
	t := strings.TrimSpace(s)
	t = strings.TrimPrefix(t, "{")
	t = strings.TrimSuffix(t, "}")
	hexPart := strings.ReplaceAll(t, "-", "")
	if len(hexPart) != 32 {
		return u, fmt.Errorf("sql: invalid UUID %q", s)
	}
	b, err := hex.DecodeString(hexPart)
	if err != nil {
		return u, fmt.Errorf("sql: invalid UUID %q", s)
	}
	copy(u[:], b)
	return u, nil
}

func NewUUID() UUID {
	var u UUID
	_, _ = rand.Read(u[:])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return u
}

func (u UUID) String() string {
	var buf [36]byte
	hex.Encode(buf[0:8], u[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], u[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], u[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], u[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], u[10:16])
	return string(buf[:])
}
func (u UUID) MarshalJSON() ([]byte, error) { return json.Marshal(u.String()) }
func (u *UUID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseUUID(s)
	*u = v
	return err
}

// JSONValue is a parsed JSON document value (object/array/scalar).
type JSONValue struct{ V any }

func ParseJSONValue(s string) (JSONValue, error) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return JSONValue{}, fmt.Errorf("sql: invalid JSON: %w", err)
	}
	return JSONValue{V: normalizeJSON(v)}, nil
}

func normalizeJSON(v any) any {
	switch t := v.(type) {
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
		f, _ := t.Float64()
		return f
	case map[string]any:
		for k, x := range t {
			t[k] = normalizeJSON(x)
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = normalizeJSON(x)
		}
		return t
	}
	return v
}

func (j JSONValue) String() string {
	b, err := json.Marshal(j.V)
	if err != nil {
		return "null"
	}
	return string(b)
}
func (j JSONValue) MarshalJSON() ([]byte, error) { return json.Marshal(j.V) }
func (j *JSONValue) UnmarshalJSON(b []byte) error {
	v, err := ParseJSONValue(string(b))
	*j = v
	return err
}

// ---- value classification ----

func isNumericValue(v any) bool {
	switch v.(type) {
	case int64, int, int32, float64, float32, Decimal, bool:
		return true
	}
	return false
}

// toDecimal converts any numeric value exactly (float via shortest repr).
func toDecimal(v any) (Decimal, bool) {
	switch n := v.(type) {
	case Decimal:
		return n, true
	case int64:
		return DecimalFromInt64(n), true
	case int:
		return DecimalFromInt64(int64(n)), true
	case int32:
		return DecimalFromInt64(int64(n)), true
	case bool:
		if n {
			return DecimalFromInt64(1), true
		}
		return DecimalFromInt64(0), true
	case float64:
		d, err := DecimalFromFloat(n)
		return d, err == nil
	case float32:
		d, err := DecimalFromFloat(float64(n))
		return d, err == nil
	}
	return Decimal{}, false
}

// numeric coerces to float64 (lossy for big int64/decimal — only for
// float contexts like AVG and legacy callers).
func numeric(v any) (float64, bool) {
	switch n := v.(type) {
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case Decimal:
		return n.Float64(), true
	case bool:
		if n {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case bool:
		if n {
			return 1, true
		}
		return 0, true
	case Decimal:
		return n.Int64()
	case float64:
		if n == math.Trunc(n) && !math.IsInf(n, 0) && n >= math.MinInt64 && n < 9223372036854775808.0 {
			return int64(n), true
		}
	}
	return 0, false
}

// typeRank orders value classes for comparison (SQLite storage classes).
func typeRank(v any) int {
	switch v.(type) {
	case nil:
		return 0
	case bool, int64, int, int32, float64, float32, Decimal:
		return 1
	case []byte:
		return 3
	default: // string, time.Time, UUID, JSONValue, maps/slices
		return 2
	}
}

// textForm is the canonical text of a value (for text-class comparison,
// CAST AS TEXT, ||, LIKE). ok=false for NULL.
func textForm(v any) (string, bool) {
	switch t := v.(type) {
	case nil:
		return "", false
	case string:
		return t, true
	case []byte:
		return string(t), true
	case bool:
		if t {
			return "1", true
		}
		return "0", true
	case int64:
		return strconv.FormatInt(t, 10), true
	case int:
		return strconv.Itoa(t), true
	case int32:
		return strconv.FormatInt(int64(t), 10), true
	case float64:
		return formatFloat(t), true
	case float32:
		return formatFloat(float64(t)), true
	case Decimal:
		return t.String(), true
	case time.Time:
		return t.Format(time.RFC3339Nano), true
	case UUID:
		return t.String(), true
	case JSONValue:
		return t.String(), true
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t), true
		}
		return string(b), true
	}
}

func formatFloat(f float64) string {
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return strconv.FormatFloat(f, 'f', 1, 64) // SQLite: 1.0 prints "1.0"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// compareValues is a total order over non-NULL values (SQLite storage
// class ordering). ok=false iff either side is NULL (unknown).
func compareValues(a, b any) (int, bool) {
	if a == nil || b == nil {
		return 0, false
	}
	ra, rb := typeRank(a), typeRank(b)
	if ra != rb {
		if ra < rb {
			return -1, true
		}
		return 1, true
	}
	switch ra {
	case 1: // numeric, exact
		da, _ := toDecimal(a)
		db, _ := toDecimal(b)
		// float NaN cannot be stored (rejected on write); treat as NULL-ish
		return da.Cmp(db), true
	case 3:
		return bytes.Compare(a.([]byte), b.([]byte)), true
	default:
		sa, _ := textForm(a)
		sb, _ := textForm(b)
		return strings.Compare(sa, sb), true
	}
}

// compareWithCollation is compareValues with a collation for text pairs.
func compareWithCollation(a, b any, coll func(string, string) int) (int, bool) {
	if coll != nil && typeRank(a) == 2 && typeRank(b) == 2 {
		sa, _ := textForm(a)
		sb, _ := textForm(b)
		c := coll(sa, sb)
		if c < 0 {
			return -1, true
		} else if c > 0 {
			return 1, true
		}
		return 0, true
	}
	return compareValues(a, b)
}

// valuesEqual: exact equality, no affinity, NULL never equals (not even
// NULL). 1 = 1.0 = Decimal(1) = TRUE; '1' != 1; blob != text.
func valuesEqual(a, b any) bool {
	cmp, ok := compareValues(a, b)
	return ok && cmp == 0
}

// valueKey is a hashable canonical key for GROUP BY / DISTINCT / UNION /
// unique checks: numerically equal values share a key, '1' differs from
// 1, NULL is its own key (grouping treats NULLs as one group), blob
// differs from text. Length-prefixed so no separator collisions.
func valueKey(v any) string {
	switch t := v.(type) {
	case nil:
		return "z"
	case bool, int64, int, int32, float64, float32, Decimal:
		d, _ := toDecimal(v)
		return "n" + d.String()
	case string:
		return "s" + strconv.Itoa(len(t)) + ":" + t
	case []byte:
		return "b" + strconv.Itoa(len(t)) + ":" + string(t)
	default:
		s, _ := textForm(v)
		return "t" + strconv.Itoa(len(s)) + ":" + s
	}
}

func rowKeyOf(vals []any) string {
	var sb strings.Builder
	for _, v := range vals {
		k := valueKey(v)
		sb.WriteString(strconv.Itoa(len(k)))
		sb.WriteByte(':')
		sb.WriteString(k)
		sb.WriteByte('|')
	}
	return sb.String()
}

// ---- affinity (SQLite) ----

type affinity int

const (
	affNone affinity = iota
	affNumeric
	affInteger
	affReal
	affText
	affBlob
)

func affinityOf(typeName string) affinity {
	t := strings.ToUpper(typeName)
	switch {
	case strings.Contains(t, "INT"):
		return affInteger
	case strings.Contains(t, "CHAR") || strings.Contains(t, "CLOB") || strings.Contains(t, "TEXT") ||
		t == "UUID" || strings.Contains(t, "DATE") || strings.Contains(t, "TIME"):
		return affText
	case strings.Contains(t, "BLOB") || t == "":
		return affBlob
	case strings.Contains(t, "REAL") || strings.Contains(t, "FLOA") || strings.Contains(t, "DOUB"):
		return affReal
	default: // DECIMAL, NUMERIC, BOOLEAN, JSON, anything else
		return affNumeric
	}
}

// applyAffinity converts v the way a column of affinity aff would for
// comparison/storage. Text that is a well-formed number becomes numeric
// under numeric affinity; numbers become text under text affinity.
func applyAffinity(v any, aff affinity) any {
	if v == nil {
		return nil
	}
	switch aff {
	case affInteger, affNumeric:
		if s, ok := v.(string); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				return n
			}
			if d, err := ParseDecimal(strings.TrimSpace(s)); err == nil {
				if iv, ok := d.Int64(); ok {
					return iv
				}
				return d
			}
		}
		if f, ok := v.(float64); ok && aff == affInteger {
			if iv, ok := toInt64(f); ok {
				return iv
			}
		}
	case affReal:
		if s, ok := v.(string); ok {
			if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
				return f
			}
		}
		if iv, ok := toInt64(v); ok {
			if _, isBool := v.(bool); !isBool {
				return float64(iv)
			}
		}
	case affText:
		if _, isStr := v.(string); !isStr {
			if s, ok := textForm(v); ok {
				if _, isBlob := v.([]byte); !isBlob {
					return s
				}
			}
		}
	}
	return v
}

// truthValue interprets a value as a SQL boolean: (value, known).
// NULL is unknown; numbers are false iff zero; text/blob cast numerically
// (SQLite: CAST('abc' AS INTEGER)=0).
func truthValue(v any) (bool, bool) {
	switch t := v.(type) {
	case nil:
		return false, false
	case bool:
		return t, true
	case int64:
		return t != 0, true
	case int:
		return t != 0, true
	case float64:
		return t != 0, true
	case Decimal:
		return t.Sign() != 0, true
	case string:
		return castToInt(t) != 0, true
	case []byte:
		return castToInt(string(t)) != 0, true
	}
	return false, false
}

// castToInt is SQLite CAST(x AS INTEGER) for text: leading numeric prefix.
func castToInt(s string) int64 {
	s = strings.TrimSpace(s)
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start {
		return 0
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil {
		if strings.HasPrefix(s, "-") {
			return math.MinInt64
		}
		return math.MaxInt64
	}
	return n
}

func castToFloat(s string) float64 {
	s = strings.TrimSpace(s)
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	seenDigit, seenDot := false, false
	for i < len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			seenDigit = true
			i++
		} else if c == '.' && !seenDot {
			seenDot = true
			i++
		} else if (c == 'e' || c == 'E') && seenDigit {
			j := i + 1
			if j < len(s) && (s[j] == '+' || s[j] == '-') {
				j++
			}
			k := j
			for k < len(s) && s[k] >= '0' && s[k] <= '9' {
				k++
			}
			if k > j {
				i = k
			}
			break
		} else {
			break
		}
	}
	if !seenDigit {
		return 0
	}
	f, _ := strconv.ParseFloat(s[:i], 64)
	return f
}

// castValue implements CAST(v AS typeName) with SQLite-leaning rules.
func castValue(v any, typeName string) (any, error) {
	if v == nil {
		return nil, nil
	}
	t := strings.ToUpper(strings.TrimSpace(typeName))
	// strip (p,s)
	if i := strings.IndexByte(t, '('); i >= 0 {
		t = strings.TrimSpace(t[:i])
	}
	switch {
	case t == "DECIMAL" || t == "NUMERIC" || t == "MONEY":
		switch x := v.(type) {
		case Decimal:
			return x, nil
		case string:
			return ParseDecimal(strings.TrimSpace(x))
		case []byte:
			return ParseDecimal(strings.TrimSpace(string(x)))
		default:
			if d, ok := toDecimal(v); ok {
				return d, nil
			}
			return nil, fmt.Errorf("sql: cannot cast %T to %s", v, typeName)
		}
	case strings.Contains(t, "INT"):
		switch x := v.(type) {
		case string:
			return castToInt(x), nil
		case []byte:
			return castToInt(string(x)), nil
		case float64:
			if math.IsNaN(x) {
				return nil, nil
			}
			if x >= 9223372036854775808.0 {
				return int64(math.MaxInt64), nil
			}
			if x <= -9223372036854775809.0 {
				return int64(math.MinInt64), nil
			}
			return int64(x), nil
		case Decimal:
			if iv, ok := x.Int64(); ok {
				return iv, nil
			}
			return int64(x.Float64()), nil
		default:
			if iv, ok := toInt64(v); ok {
				return iv, nil
			}
			return nil, fmt.Errorf("sql: cannot cast %T to %s", v, typeName)
		}
	case t == "REAL" || t == "FLOAT" || t == "DOUBLE" || t == "DOUBLE PRECISION":
		switch x := v.(type) {
		case string:
			return castToFloat(x), nil
		case []byte:
			return castToFloat(string(x)), nil
		default:
			if f, ok := numeric(v); ok {
				return f, nil
			}
			return nil, fmt.Errorf("sql: cannot cast %T to %s", v, typeName)
		}
	case t == "BOOLEAN" || t == "BOOL":
		b, known := truthValue(v)
		if !known {
			return nil, nil
		}
		return b, nil
	case t == "BLOB" || t == "BYTEA" || t == "BINARY" || t == "VARBINARY":
		switch x := v.(type) {
		case []byte:
			return x, nil
		default:
			s, _ := textForm(v)
			return []byte(s), nil
		}
	case t == "UUID":
		switch x := v.(type) {
		case UUID:
			return x, nil
		case string:
			return ParseUUID(x)
		case []byte:
			if len(x) == 16 {
				var u UUID
				copy(u[:], x)
				return u, nil
			}
			return ParseUUID(string(x))
		default:
			return nil, fmt.Errorf("sql: cannot cast %T to UUID", v)
		}
	case t == "JSON" || t == "JSONB":
		switch x := v.(type) {
		case JSONValue:
			return x, nil
		case string:
			return ParseJSONValue(x)
		case []byte:
			return ParseJSONValue(string(x))
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return nil, err
			}
			return ParseJSONValue(string(b))
		}
	case strings.Contains(t, "DATE") || strings.Contains(t, "TIME"):
		switch x := v.(type) {
		case time.Time:
			return x, nil
		case string:
			return parseTime(x)
		case int64: // unix seconds
			return time.Unix(x, 0).UTC(), nil
		default:
			return nil, fmt.Errorf("sql: cannot cast %T to %s", v, typeName)
		}
	default: // TEXT and anything else: text form (affinity TEXT)
		if b, ok := v.([]byte); ok {
			return string(b), nil
		}
		s, _ := textForm(v)
		return s, nil
	}
}

var timeLayouts = []string{
	time.RFC3339Nano, time.RFC3339,
	"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02",
	"15:04:05.999999999", "15:04:05", "15:04",
}

func parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("sql: invalid timestamp %q", s)
}

// normalizeArg converts a caller-supplied argument into the value set,
// rejecting types that would silently misbehave.
func normalizeArg(v any) (any, error) {
	switch t := v.(type) {
	case nil, bool, int64, float64, string, []byte, time.Time, Decimal, UUID, JSONValue:
		if f, ok := t.(float64); ok && (math.IsNaN(f) || math.IsInf(f, 0)) {
			return nil, fmt.Errorf("sql: NaN/Inf are not valid SQL values")
		}
		return t, nil
	case int:
		return int64(t), nil
	case int8:
		return int64(t), nil
	case int16:
		return int64(t), nil
	case int32:
		return int64(t), nil
	case uint:
		if uint64(t) > math.MaxInt64 {
			return nil, fmt.Errorf("sql: uint argument overflows int64")
		}
		return int64(t), nil
	case uint8:
		return int64(t), nil
	case uint16:
		return int64(t), nil
	case uint32:
		return int64(t), nil
	case uint64:
		if t > math.MaxInt64 {
			return nil, fmt.Errorf("sql: uint64 argument overflows int64")
		}
		return int64(t), nil
	case float32:
		return float64(t), nil
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n, nil
		}
		return ParseDecimal(t.String())
	case *big.Int:
		if t.IsInt64() {
			return t.Int64(), nil
		}
		return Decimal{coeff: new(big.Int).Set(t)}, nil
	case map[string]any, []any:
		return JSONValue{V: normalizeJSON(t)}, nil
	default:
		// driver.Valuer and friends: try JSON round-trip for structs/maps
		b, err := json.Marshal(t)
		if err != nil {
			return nil, fmt.Errorf("sql: unsupported argument type %T", v)
		}
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			return s, nil
		}
		return ParseJSONValue(string(b))
	}
}

// arithOp evaluates + - * / % with exact int64/decimal semantics.
// NULL propagates; division/modulo by zero yields NULL (SQLite).
func arithOp(op string, a, b any) (any, error) {
	if a == nil || b == nil {
		return nil, nil
	}
	// SQLite casts text/blob operands numerically in arithmetic.
	a = arithOperand(a)
	b = arithOperand(b)
	_, aFloat := a.(float64)
	_, bFloat := b.(float64)
	_, aDec := a.(Decimal)
	_, bDec := b.(Decimal)
	if aFloat || bFloat {
		fa, _ := numeric(a)
		fb, _ := numeric(b)
		switch op {
		case "+":
			return fa + fb, nil
		case "-":
			return fa - fb, nil
		case "*":
			return fa * fb, nil
		case "/":
			if fb == 0 {
				return nil, nil
			}
			return fa / fb, nil
		case "%":
			if fb == 0 {
				return nil, nil
			}
			return math.Mod(fa, fb), nil
		}
	}
	if aDec || bDec {
		da, _ := toDecimal(a)
		db, _ := toDecimal(b)
		switch op {
		case "+":
			return da.Add(db), nil
		case "-":
			return da.Sub(db), nil
		case "*":
			return da.Mul(db), nil
		case "/":
			if db.Sign() == 0 {
				return nil, nil
			}
			return da.Div(db), nil
		case "%":
			if db.Sign() == 0 {
				return nil, nil
			}
			// truncated remainder, sign of dividend
			q := da.Div(db)
			qi, _ := q.Int64()
			if q.normalize().scale != 0 {
				qi = int64(q.Float64())
			}
			return da.Sub(db.Mul(DecimalFromInt64(qi))), nil
		}
	}
	ia, _ := toInt64(a)
	ib, _ := toInt64(b)
	switch op {
	case "+":
		if (ib > 0 && ia > math.MaxInt64-ib) || (ib < 0 && ia < math.MinInt64-ib) {
			return nil, fmt.Errorf("sql: integer overflow")
		}
		return ia + ib, nil
	case "-":
		if (ib < 0 && ia > math.MaxInt64+ib) || (ib > 0 && ia < math.MinInt64+ib) {
			return nil, fmt.Errorf("sql: integer overflow")
		}
		return ia - ib, nil
	case "*":
		if ia != 0 && ib != 0 {
			r := ia * ib
			if r/ia != ib {
				return nil, fmt.Errorf("sql: integer overflow")
			}
			return r, nil
		}
		return int64(0), nil
	case "/":
		if ib == 0 {
			return nil, nil
		}
		if ia == math.MinInt64 && ib == -1 {
			return nil, fmt.Errorf("sql: integer overflow")
		}
		return ia / ib, nil
	case "%":
		if ib == 0 {
			return nil, nil
		}
		return ia % ib, nil
	}
	return nil, fmt.Errorf("sql: unsupported arithmetic operator %q", op)
}

func arithOperand(v any) any {
	switch t := v.(type) {
	case string:
		// '5' -> 5, '5.5' -> 5.5, '5abc' -> 5, 'abc' -> 0 (SQLite)
		s := strings.TrimSpace(t)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n
		}
		if d, err := ParseDecimal(s); err == nil {
			return d
		}
		return castToInt(t)
	case []byte:
		return arithOperand(string(t))
	case bool:
		if t {
			return int64(1)
		}
		return int64(0)
	case time.Time, UUID, JSONValue:
		s, _ := textForm(v)
		return arithOperand(s)
	}
	return v
}

func negate(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	switch t := arithOperand(v).(type) {
	case int64:
		if t == math.MinInt64 {
			return nil, fmt.Errorf("sql: integer overflow")
		}
		return -t, nil
	case float64:
		return -t, nil
	case Decimal:
		return t.Neg(), nil
	}
	return nil, fmt.Errorf("sql: cannot negate %T", v)
}

// displayName for error messages.
func valueTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "NULL"
	case bool:
		return "BOOLEAN"
	case int64, int, int32:
		return "INTEGER"
	case float64, float32:
		return "REAL"
	case Decimal:
		return "DECIMAL"
	case string:
		return "TEXT"
	case []byte:
		return "BLOB"
	case time.Time:
		return "TIMESTAMP"
	case UUID:
		return "UUID"
	case JSONValue:
		return "JSON"
	}
	return fmt.Sprintf("%T", v)
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }
