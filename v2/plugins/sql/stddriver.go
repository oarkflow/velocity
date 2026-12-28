package sql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// database/sql driver.
//
// Column order is the query's projection order (including SELECT *,
// aggregates, expressions, duplicates) both inside and outside
// transactions — the old driver sorted map keys and lost order in Tx.
// Prepare validates the statement and reports NumInput. LastInsertId
// is supported. Named arguments (sql.Named) are supported.
type stdDriver struct{ eng *Engine }

func (d *stdDriver) Open(name string) (driver.Conn, error) {
	return &stdConn{eng: d.eng}, nil
}

// RegisterStdDriver registers the engine as a database/sql driver under
// name (default "velocity-sql"). Registering the same name twice panics
// in database/sql; callers should register once per name.
func (e *Engine) RegisterStdDriver(name string) {
	if name == "" {
		name = "velocity-sql"
	}
	sql.Register(name, &stdDriver{eng: e})
}

// OpenDB returns a *sql.DB backed directly by this engine (no global
// registration needed). Each pooled connection shares the engine.
func (e *Engine) OpenDB() *sql.DB {
	return sql.OpenDB(&stdConnector{eng: e})
}

type stdConnector struct{ eng *Engine }

func (c *stdConnector) Connect(context.Context) (driver.Conn, error) {
	return &stdConn{eng: c.eng}, nil
}
func (c *stdConnector) Driver() driver.Driver { return &stdDriver{eng: c.eng} }

type stdConn struct {
	eng *Engine
	tx  *tx
}

var (
	_ driver.Conn               = (*stdConn)(nil)
	_ driver.ExecerContext      = (*stdConn)(nil)
	_ driver.QueryerContext     = (*stdConn)(nil)
	_ driver.ConnPrepareContext = (*stdConn)(nil)
	_ driver.ConnBeginTx        = (*stdConn)(nil)
	_ driver.Pinger             = (*stdConn)(nil)
	_ driver.Validator          = (*stdConn)(nil)
	_ driver.SessionResetter    = (*stdConn)(nil)
)

func (c *stdConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *stdConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	prepared, err := c.eng.Prepare(ctx, query)
	if err != nil {
		return nil, err
	}
	return &stdStmt{conn: c, prepared: prepared.(*preparedStmt), query: query}, nil
}

func (c *stdConn) Close() error {
	if c.tx != nil {
		_ = c.tx.Rollback()
		c.tx = nil
	}
	return nil
}

func (c *stdConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *stdConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.ReadOnly {
		return nil, errors.New("sql: read-only transactions are not supported")
	}
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) {
		return nil, errors.New("sql: only the default isolation level is supported")
	}
	if c.tx != nil {
		return nil, errors.New("sql: already in a transaction")
	}
	txv, err := c.eng.Begin(ctx)
	if err != nil {
		return nil, err
	}
	c.tx = txv.(*tx)
	return &stdTx{conn: c}, nil
}

func (c *stdConn) Ping(ctx context.Context) error { return ctx.Err() }
func (c *stdConn) IsValid() bool                  { return true }
func (c *stdConn) ResetSession(ctx context.Context) error {
	if c.tx != nil {
		_ = c.tx.Rollback()
		c.tx = nil
	}
	return ctx.Err()
}

func namedArgsToAny(args []driver.NamedValue) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if a.Name != "" {
			out[i] = api.NamedArg{Name: a.Name, Value: a.Value}
		} else {
			out[i] = a.Value
		}
	}
	return out
}

func (c *stdConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	anyArgs := namedArgsToAny(args)
	if c.tx != nil {
		n, err := c.tx.Exec(ctx, query, anyArgs...)
		if err != nil {
			return nil, err
		}
		return stdResult{rows: n, lastID: lastIDOf(c.eng)}, nil
	}
	n, err := c.eng.Exec(ctx, query, anyArgs...)
	if err != nil {
		return nil, err
	}
	return stdResult{rows: n, lastID: lastIDOf(c.eng)}, nil
}

func (c *stdConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	anyArgs := namedArgsToAny(args)
	if c.tx != nil {
		rs, err := c.tx.QueryOrdered(ctx, query, anyArgs...)
		if err != nil {
			return nil, err
		}
		return &stdRows{cols: rs.Columns, vals: rs.Values}, nil
	}
	rs, err := c.eng.QueryOrdered(ctx, query, anyArgs...)
	if err != nil {
		return nil, err
	}
	return &stdRows{cols: rs.Columns, vals: rs.Values}, nil
}

type stdTx struct{ conn *stdConn }

func (t *stdTx) Commit() error {
	tx := t.conn.tx
	t.conn.tx = nil
	if tx == nil {
		return errors.New("sql: no transaction in progress")
	}
	return tx.Commit()
}

func (t *stdTx) Rollback() error {
	tx := t.conn.tx
	t.conn.tx = nil
	if tx == nil {
		return errors.New("sql: no transaction in progress")
	}
	return tx.Rollback()
}

type stdStmt struct {
	conn     *stdConn
	prepared *preparedStmt
	query    string
}

var (
	_ driver.Stmt              = (*stdStmt)(nil)
	_ driver.StmtExecContext   = (*stdStmt)(nil)
	_ driver.StmtQueryContext  = (*stdStmt)(nil)
	_ driver.NamedValueChecker = (*stdStmt)(nil)
)

func (s *stdStmt) Close() error  { return s.prepared.Close() }
func (s *stdStmt) NumInput() int { return s.prepared.NumInput() }

func (s *stdStmt) CheckNamedValue(nv *driver.NamedValue) error {
	switch nv.Value.(type) {
	case nil, bool, int64, float64, string, []byte, time.Time:
		return nil
	case int:
		nv.Value = int64(nv.Value.(int))
		return nil
	case Decimal:
		nv.Value = nv.Value.(Decimal).String()
		return nil
	case UUID:
		nv.Value = nv.Value.(UUID).String()
		return nil
	case JSONValue:
		nv.Value = jsonText(nv.Value.(JSONValue))
		return nil
	}
	return driver.ErrSkip
}

func (s *stdStmt) Exec(args []driver.Value) (driver.Result, error) {
	named := make([]driver.NamedValue, len(args))
	for i, a := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return s.ExecContext(context.Background(), named)
}

func (s *stdStmt) Query(args []driver.Value) (driver.Rows, error) {
	named := make([]driver.NamedValue, len(args))
	for i, a := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return s.QueryContext(context.Background(), named)
}

func (s *stdStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	anyArgs := namedArgsToAny(args)
	if s.conn.tx != nil {
		// Prepared statement bound to engine; run through Tx for undo.
		n, err := s.conn.tx.Exec(ctx, s.query, anyArgs...)
		if err != nil {
			return nil, err
		}
		return stdResult{rows: n, lastID: lastIDOf(s.conn.eng)}, nil
	}
	n, err := s.prepared.Exec(ctx, anyArgs...)
	if err != nil {
		return nil, err
	}
	return stdResult{rows: n, lastID: lastIDOf(s.conn.eng)}, nil
}

func (s *stdStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	anyArgs := namedArgsToAny(args)
	if s.conn.tx != nil {
		rs, err := s.conn.tx.QueryOrdered(ctx, s.query, anyArgs...)
		if err != nil {
			return nil, err
		}
		return &stdRows{cols: rs.Columns, vals: rs.Values}, nil
	}
	rs, err := s.prepared.Query(ctx, anyArgs...)
	if err != nil {
		return nil, err
	}
	return &stdRows{cols: rs.Columns, vals: rs.Values}, nil
}

type stdResult struct {
	rows   int64
	lastID int64
}

func (r stdResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r stdResult) RowsAffected() (int64, error) { return r.rows, nil }

type stdRows struct {
	cols []string
	vals [][]any
	pos  int
}

var (
	_ driver.Rows                           = (*stdRows)(nil)
	_ driver.RowsColumnTypeScanType         = (*stdRows)(nil)
	_ driver.RowsColumnTypeDatabaseTypeName = (*stdRows)(nil)
)

func (r *stdRows) Columns() []string { return r.cols }
func (r *stdRows) Close() error      { return nil }

func (r *stdRows) Next(dest []driver.Value) error {
	if r.pos >= len(r.vals) {
		return io.EOF
	}
	row := r.vals[r.pos]
	r.pos++
	for i := range dest {
		if i < len(row) {
			dest[i] = driverValue(row[i])
		} else {
			dest[i] = nil
		}
	}
	return nil
}

func driverValue(v any) driver.Value {
	switch t := v.(type) {
	case nil, bool, int64, float64, string, []byte, time.Time:
		return t
	case Decimal:
		return t.String()
	case UUID:
		return t.String()
	case JSONValue:
		return jsonText(t)
	case int:
		return int64(t)
	default:
		return fmt.Sprint(v)
	}
}

func (r *stdRows) ColumnTypeScanType(index int) reflect.Type {
	for _, row := range r.vals {
		if index < len(row) && row[index] != nil {
			switch row[index].(type) {
			case int64:
				return reflect.TypeOf(int64(0))
			case float64:
				return reflect.TypeOf(float64(0))
			case string, Decimal, UUID, JSONValue:
				return reflect.TypeOf("")
			case bool:
				return reflect.TypeOf(false)
			case []byte:
				return reflect.TypeOf([]byte(nil))
			case time.Time:
				return reflect.TypeOf(time.Time{})
			}
		}
	}
	return reflect.TypeOf(new(any)).Elem()
}

func (r *stdRows) ColumnTypeDatabaseTypeName(index int) string {
	for _, row := range r.vals {
		if index < len(row) && row[index] != nil {
			switch row[index].(type) {
			case int64:
				return "INTEGER"
			case float64:
				return "REAL"
			case string:
				return "TEXT"
			case bool:
				return "BOOLEAN"
			case []byte:
				return "BLOB"
			case Decimal:
				return "DECIMAL"
			case time.Time:
				return "TIMESTAMP"
			case UUID:
				return "UUID"
			case JSONValue:
				return "JSON"
			}
		}
	}
	return ""
}

func lastIDOf(e *Engine) int64 {
	id, _ := e.LastInsertID()
	return id
}

func jsonText(j JSONValue) string {
	s, _ := textForm(j)
	return s
}

// Open returns a *sql.DB backed by eng (compat helper).
func Open(eng *Engine) (*sql.DB, error) {
	if eng == nil {
		return nil, errors.New("sql: Open requires a non-nil engine")
	}
	return eng.OpenDB(), nil
}
