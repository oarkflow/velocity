package sql

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Column describes one table column, as declared by CREATE TABLE.
type Column struct {
	Name          string
	Type          string // declared type name, upper-case ("" = no affinity)
	Precision     int    `json:",omitempty"`
	Scale         int    `json:",omitempty"`
	PrimaryKey    bool
	NotNull       bool
	AutoIncrement bool
	Unique        bool   `json:",omitempty"`
	Collation     string `json:",omitempty"`
	// DefaultExpr / CheckExpr / GeneratedExpr are serialized expression
	// trees (see exprserde.go), evaluated on every write path.
	DefaultExpr   string `json:",omitempty"`
	CheckExpr     string `json:",omitempty"`
	GeneratedExpr string `json:",omitempty"`
	References    *FKDef `json:",omitempty"`
}

// FKDef is a foreign-key constraint.
type FKDef struct {
	Columns  []string `json:",omitempty"` // local columns (empty on column-level)
	RefTable string
	RefCols  []string
	OnDelete string `json:",omitempty"` // "", CASCADE, SET NULL, SET DEFAULT, RESTRICT, NO ACTION
	OnUpdate string `json:",omitempty"`
}

// CheckDef is a table-level CHECK constraint.
type CheckDef struct {
	Name string `json:",omitempty"`
	Expr string // serialized expression
}

// IndexDef is a declared index. Indexes are explicit (CREATE INDEX,
// UNIQUE constraints, or the legacy auto-index compat path) — a new table
// does NOT get an index on every column.
type IndexDef struct {
	Name        string
	Columns     []string
	Desc        []bool   `json:",omitempty"`
	Unique      bool     `json:",omitempty"`
	Method      string   `json:",omitempty"` // "" = btree; else registered index method
	PartialExpr string   `json:",omitempty"` // serialized WHERE for partial index
	Exprs       []string `json:",omitempty"` // serialized expression per column (expression index); empty entry = plain column
}

// Schema is a table's persisted definition.
type Schema struct {
	Table   string
	Columns []Column
	// PKOrder lists primary-key columns in declared order (1 = single,
	// >1 = composite). Empty means a rowid table (hidden _rowid_ PK).
	PKOrder []string
	Uniques [][]string `json:",omitempty"`
	Checks  []CheckDef `json:",omitempty"`
	FKs     []FKDef    `json:",omitempty"`
	Indexes []IndexDef `json:",omitempty"`
	// Version is the schema format version. 0 = legacy (pre-v2.1, auto
	// index on every column, old index key encoding). Legacy tables are
	// read via scan and migrated (indexes rebuilt, Version set) on first
	// write or REINDEX — see migrateLegacy in exec.go.
	Version int `json:",omitempty"`
	// AutoIndex records the legacy/compat policy: maintain an equality+
	// range index on every column. Set for migrated legacy tables and
	// when the engine option WithAutoIndexes(true) is used at CREATE.
	AutoIndex bool `json:",omitempty"`
	// Stats from ANALYZE (planner input). RowCount -1/0 = unknown.
	RowCount int64            `json:",omitempty"`
	Distinct map[string]int64 `json:",omitempty"`
	// ViewSQL, when set, makes this a view: the SELECT text to expand.
	ViewSQL string `json:",omitempty"`
}

func (s *Schema) PrimaryKeyColumn() (Column, bool) {
	if len(s.PKOrder) != 1 {
		return Column{}, false
	}
	for _, c := range s.Columns {
		if c.Name == s.PKOrder[0] {
			return c, true
		}
	}
	return Column{}, false
}

func (s *Schema) PrimaryKeyColumns() []Column {
	out := make([]Column, 0, len(s.PKOrder))
	for _, name := range s.PKOrder {
		for _, c := range s.Columns {
			if c.Name == name {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func (s *Schema) column(name string) (Column, bool) {
	for _, c := range s.Columns {
		if strings.EqualFold(c.Name, name) {
			return c, true
		}
	}
	return Column{}, false
}

func (s *Schema) hasColumn(name string) bool {
	_, ok := s.column(name)
	return ok
}

// canonicalColumn returns the declared spelling of a column name.
func (s *Schema) canonicalColumn(name string) (string, bool) {
	c, ok := s.column(name)
	return c.Name, ok
}

func (s *Schema) isPK(name string) bool {
	for _, p := range s.PKOrder {
		if strings.EqualFold(p, name) {
			return true
		}
	}
	return false
}

// keyComponent escapes a name for use inside a KV key so table/column
// names containing '/' or '%' cannot collide with the key layout.
// Names without those bytes are unchanged (legacy keys stay valid).
func keyComponent(s string) string {
	if !strings.ContainsAny(s, "%/") {
		return s
	}
	r := strings.NewReplacer("%", "%25", "/", "%2F")
	return r.Replace(s)
}

func schemaKey(table string) string { return "sql/" + keyComponent(table) + "/schema" }
func schemaRegistryKey(table string) string {
	return "sql/__meta__/schemas/" + keyComponent(table)
}
func rowKey(table, pk string) string { return "sql/" + keyComponent(table) + "/row/" + pk }
func rowPrefix(table string) string  { return "sql/" + keyComponent(table) + "/row/" }
func seqKey(table string) string     { return "sql/" + keyComponent(table) + "/seq" }
func tablePrefix(table string) string {
	return "sql/" + keyComponent(table) + "/"
}

func loadSchemaRaw(ctx context.Context, kv api.KVService, table string) (*Schema, error) {
	b, ok, err := kv.Get(ctx, schemaKey(table))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("sql: table %q does not exist", table)
	}
	var s Schema
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("sql: corrupt schema for table %q: %w", table, err)
	}
	if s.Table == "" {
		s.Table = table
	}
	return &s, nil
}

// loadSchema loads through the engine's schema cache when a session is
// present in ctx.
func loadSchema(ctx context.Context, kv api.KVService, table string) (*Schema, error) {
	if sess := sessFrom(ctx); sess != nil && sess.eng != nil {
		return sess.eng.loadSchemaCached(ctx, table)
	}
	return loadSchemaRaw(ctx, kv, table)
}

func tableExists(ctx context.Context, kv api.KVService, table string) (bool, error) {
	return kv.Exists(ctx, schemaKey(table))
}

func saveSchema(ctx context.Context, kv api.KVService, s *Schema) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := kv.Put(ctx, schemaKey(s.Table), b); err != nil {
		return err
	}
	// Schema registry index so listSchemas is O(#tables), not a scan of
	// the whole sql/ keyspace (which includes every row).
	if err := kv.Put(ctx, schemaRegistryKey(s.Table), []byte(s.Table)); err != nil {
		return err
	}
	if sess := sessFrom(ctx); sess != nil && sess.eng != nil {
		sess.eng.invalidateSchema(ctx, s.Table)
	}
	return nil
}

// pkString renders a primary-key value as its row-key suffix. Type
// enforcement + affinity on write guarantee one canonical Go type per PK
// column, so 1 (INT PK) and '1' (TEXT PK) can never both occur in one
// table; the rendering is the value's canonical text.
func pkString(v any) (string, error) {
	if v == nil {
		return "", fmt.Errorf("sql: primary key value cannot be NULL")
	}
	s, _ := textForm(v)
	return s, nil
}

func encodePK(vals []any) (string, error) {
	if len(vals) == 1 {
		return pkString(vals[0])
	}
	var sb strings.Builder
	for _, v := range vals {
		s, err := pkString(v)
		if err != nil {
			return "", err
		}
		sb.WriteString(strconv.Itoa(len(s)))
		sb.WriteByte(':')
		sb.WriteString(s)
		sb.WriteByte('|')
	}
	return sb.String(), nil
}

// coerceForColumn validates/converts a value for storage in col and
// returns the in-memory typed value. This is the type-enforcement point
// used by every write path (INSERT/UPDATE/ALTER backfill/REPLACE/upsert).
//
// Rules (SQLite affinity + strictness where SQLite is silent-wrong):
//   - NULL passes (NOT NULL checked separately).
//   - INTEGER columns: int64 exact; integral float/decimal; numeric text
//     that parses exactly; bool as 0/1. Non-numeric text is an ERROR
//     (SQLite would store it; silently storing 'five' in an INT column is
//     the audit's P0, so we refuse).
//   - REAL: any numeric; numeric text.
//   - DECIMAL/NUMERIC: exact Decimal from int/float/text; precision/scale
//     enforced (overflow = error, excess scale rounded half-up... see
//     below: rounded to scale, error if integer digits exceed precision).
//   - TEXT/VARCHAR/CHAR: text form of scalars; blob must be valid UTF-8.
//     VARCHAR(n) length enforced.
//   - BOOLEAN: bool, 0/1, 'true'/'false'/'t'/'f'/'yes'/'no'.
//   - BLOB: []byte; text as bytes.
//   - DATE/TIME/TIMESTAMP: time.Time or parseable text.
//   - UUID: UUID or parseable text.
//   - JSON/JSONB: JSONValue or valid JSON text.
//   - No type / unknown type: affinity conversion only (SQLite-like).
func coerceForColumn(col Column, v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	t := strings.ToUpper(col.Type)
	bad := func() (any, error) {
		return nil, fmt.Errorf("sql: value %v (%s) is not valid for column %q of type %s",
			v, valueTypeName(v), col.Name, col.Type)
	}
	switch {
	case strings.Contains(t, "INT"):
		switch x := v.(type) {
		case bool:
			if x {
				return int64(1), nil
			}
			return int64(0), nil
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
				return n, nil
			}
			return bad()
		case []byte:
			if n, err := strconv.ParseInt(strings.TrimSpace(string(x)), 10, 64); err == nil {
				return n, nil
			}
			return bad()
		default:
			if iv, ok := toInt64(v); ok {
				return iv, nil
			}
			return bad()
		}
	case t == "DECIMAL" || t == "NUMERIC" || t == "MONEY" || t == "DEC":
		var d Decimal
		switch x := v.(type) {
		case Decimal:
			d = x
		case string:
			parsed, err := ParseDecimal(strings.TrimSpace(x))
			if err != nil {
				return bad()
			}
			d = parsed
		case []byte:
			parsed, err := ParseDecimal(strings.TrimSpace(string(x)))
			if err != nil {
				return bad()
			}
			d = parsed
		default:
			parsed, ok := toDecimal(v)
			if !ok {
				return bad()
			}
			d = parsed
		}
		if col.Precision > 0 {
			scale := col.Scale
			d = decimalFromRat(d.rat(), int32(scale))
			intDigits := len(strings.TrimLeft(strings.SplitN(strings.TrimPrefix(d.String(), "-"), ".", 2)[0], "0"))
			if intDigits > col.Precision-scale {
				return nil, fmt.Errorf("sql: value %s overflows DECIMAL(%d,%d) column %q",
					d.String(), col.Precision, scale, col.Name)
			}
		}
		return d, nil
	case t == "REAL" || t == "FLOAT" || t == "DOUBLE" || t == "DOUBLE PRECISION" || strings.Contains(t, "FLOA"):
		switch x := v.(type) {
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
			if err != nil {
				return bad()
			}
			return f, nil
		default:
			if f, ok := numeric(v); ok {
				return f, nil
			}
			return bad()
		}
	case t == "BOOLEAN" || t == "BOOL":
		switch x := v.(type) {
		case bool:
			return x, nil
		case string:
			switch strings.ToLower(strings.TrimSpace(x)) {
			case "true", "t", "yes", "y", "1":
				return true, nil
			case "false", "f", "no", "n", "0":
				return false, nil
			}
			return bad()
		default:
			if iv, ok := toInt64(v); ok && (iv == 0 || iv == 1) {
				return iv == 1, nil
			}
			return bad()
		}
	case strings.Contains(t, "BLOB") || t == "BYTEA" || t == "BINARY" || t == "VARBINARY":
		switch x := v.(type) {
		case []byte:
			return x, nil
		case string:
			return []byte(x), nil
		default:
			s, _ := textForm(v)
			return []byte(s), nil
		}
	case t == "UUID":
		switch x := v.(type) {
		case UUID:
			return x, nil
		case string:
			u, err := ParseUUID(x)
			if err != nil {
				return bad()
			}
			return u, nil
		case []byte:
			if len(x) == 16 {
				var u UUID
				copy(u[:], x)
				return u, nil
			}
			u, err := ParseUUID(string(x))
			if err != nil {
				return bad()
			}
			return u, nil
		default:
			return bad()
		}
	case t == "JSON" || t == "JSONB":
		switch x := v.(type) {
		case JSONValue:
			return x, nil
		case string:
			j, err := ParseJSONValue(x)
			if err != nil {
				return bad()
			}
			return j, nil
		case []byte:
			j, err := ParseJSONValue(string(x))
			if err != nil {
				return bad()
			}
			return j, nil
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return bad()
			}
			j, err := ParseJSONValue(string(b))
			if err != nil {
				return bad()
			}
			return j, nil
		}
	case strings.Contains(t, "DATE") || strings.Contains(t, "TIME"):
		switch x := v.(type) {
		case time.Time:
			return x, nil
		case string:
			tm, err := parseTime(x)
			if err != nil {
				return bad()
			}
			return tm, nil
		case int64:
			return time.Unix(x, 0).UTC(), nil
		default:
			return bad()
		}
	case strings.Contains(t, "CHAR") || strings.Contains(t, "TEXT") || strings.Contains(t, "CLOB") || t == "STRING":
		var s string
		switch x := v.(type) {
		case string:
			s = x
		case []byte:
			s = string(x)
		case JSONValue, UUID, time.Time, Decimal, bool, int64, int, float64:
			s, _ = textForm(v)
		default:
			return bad()
		}
		if col.Precision > 0 && runeLen(s) > col.Precision {
			return nil, fmt.Errorf("sql: value too long for column %q (%s(%d))", col.Name, col.Type, col.Precision)
		}
		return s, nil
	default:
		// Unknown/no type: affinity conversion, no rejection.
		return applyAffinity(v, affinityOf(col.Type)), nil
	}
}

// storedForm converts a typed in-memory value to its JSON-row form.
func storedForm(v any) any {
	switch t := v.(type) {
	case Decimal:
		return t.String()
	case UUID:
		return t.String()
	case time.Time:
		return t.Format(time.RFC3339Nano)
	case []byte:
		return base64.StdEncoding.EncodeToString(t)
	case JSONValue:
		return t.V
	}
	return v
}

// decodeStored converts a JSON-decoded row value back to the typed value
// for col. Legacy rows (written before type enforcement) that don't fit
// the declared type are returned as-is rather than erroring reads —
// writes are strict, reads of old data stay available.
func decodeStored(col Column, v any) any {
	if v == nil {
		return nil
	}
	t := strings.ToUpper(col.Type)
	switch {
	case t == "DECIMAL" || t == "NUMERIC" || t == "MONEY" || t == "DEC":
		if _, ok := v.(Decimal); ok {
			return v
		}
		if s, ok := v.(string); ok {
			if d, err := ParseDecimal(s); err == nil {
				return d
			}
		}
		if d, ok := toDecimal(v); ok {
			return d
		}
	case strings.Contains(t, "BLOB") || t == "BYTEA" || t == "BINARY" || t == "VARBINARY":
		if s, ok := v.(string); ok {
			if b, err := base64.StdEncoding.DecodeString(s); err == nil {
				return b
			}
			return []byte(s)
		}
	case t == "UUID":
		if s, ok := v.(string); ok {
			if u, err := ParseUUID(s); err == nil {
				return u
			}
		}
	case strings.Contains(t, "DATE") || strings.Contains(t, "TIME"):
		if s, ok := v.(string); ok {
			if tm, err := parseTime(s); err == nil {
				return tm
			}
		}
	case t == "JSON" || t == "JSONB":
		if _, ok := v.(JSONValue); !ok {
			return JSONValue{V: normalizeJSON(v)}
		}
	case t == "BOOLEAN" || t == "BOOL":
		if iv, ok := v.(int64); ok {
			return iv != 0
		}
		if f, ok := v.(float64); ok {
			return f != 0
		}
	case strings.Contains(t, "INT"):
		if f, ok := v.(float64); ok {
			if iv, ok := toInt64(f); ok {
				return iv
			}
		}
	}
	return v
}

// encodeRowJSON marshals a typed row for KV storage.
func encodeRowJSON(schema *Schema, row api.Row) ([]byte, error) {
	out := make(map[string]any, len(row))
	for k, v := range row {
		out[k] = storedForm(v)
	}
	return json.Marshal(out)
}

// decodeRowForSchema decodes stored JSON and restores typed values.
// Columns not in the schema (legacy extra keys) pass through.
func decodeRowForSchema(schema *Schema, data []byte) (api.Row, error) {
	row, err := decodeRowJSON(data)
	if err != nil {
		return nil, err
	}
	if schema == nil {
		return row, nil
	}
	for _, col := range schema.Columns {
		if v, ok := row[col.Name]; ok {
			row[col.Name] = decodeStored(col, v)
		}
	}
	return row, nil
}

// fillRowDefaults ensures every schema column is present in row (NULL if
// absent) so SELECT * / projection see a uniform shape.
func fillRowDefaults(schema *Schema, row api.Row) api.Row {
	for _, col := range schema.Columns {
		if _, ok := row[col.Name]; !ok {
			row[col.Name] = nil
		}
	}
	return row
}
