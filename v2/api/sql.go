package api

import (
	"context"
	"database/sql"
)

// Row is a single result row keyed by column name. A map cannot hold two
// columns with the same name (e.g. SELECT * over a join of tables that
// both have "id"); for those, use the ordered result surface
// (SQLResult / SQLCursor), where every column is present in SELECT order.
// In a Row, the first column of a duplicated name wins.
type Row map[string]any

// SQLEngine is the surface plugins/sql exposes, backing a database/sql
// driver that runs atop KVService instead of a concrete storage type —
// decoupling the SQL layer from any one storage implementation.
//
// Semantics are SQLite-leaning: three-valued NULL logic, type affinity,
// DISTINCT/HAVING/CTE/window functions, enforced constraints, and loud
// errors for anything unsupported (a clause is never silently ignored).
type SQLEngine interface {
	Exec(ctx context.Context, query string, args ...any) (rowsAffected int64, err error)
	Query(ctx context.Context, query string, args ...any) (rows []Row, err error)
	Begin(ctx context.Context) (Tx, error)
}

// Tx is a SQL transaction. A failed statement is rolled back atomically
// and does not poison the transaction (SQLite semantics); Rollback undoes
// every statement since Begin (or to a savepoint).
type Tx interface {
	Exec(ctx context.Context, query string, args ...any) (int64, error)
	Query(ctx context.Context, query string, args ...any) ([]Row, error)
	Commit() error
	Rollback() error
}

// SQLResult is an ordered result set: Columns in SELECT order (duplicates
// preserved) and Values row-major, aligned with Columns.
type SQLResult struct {
	Columns []string
	Values  [][]any
	// Rows is the map view of Values (first duplicate name wins).
	Rows []Row
}

// OrderedSQLEngine is implemented by engines that can return ordered
// columns and RETURNING output. ExecReturning returns the RETURNING rows
// of an INSERT/UPDATE/DELETE (empty when the statement has none).
type OrderedSQLEngine interface {
	QueryOrdered(ctx context.Context, query string, args ...any) (*SQLResult, error)
	ExecReturning(ctx context.Context, query string, args ...any) (rowsAffected int64, returning *SQLResult, err error)
	LastInsertID() (int64, bool)
}

// SQLCursor streams result rows one at a time. Next returns false at end
// of input or on error (see Err). The cursor honours ctx cancellation
// between rows and the engine's configured row limit. Close releases it;
// Close is idempotent.
type SQLCursor interface {
	Columns() []string
	Next() bool
	// Values returns the current row, aligned with Columns. The slice is
	// reused by the next Next call — copy it to retain.
	Values() []any
	Row() Row
	Err() error
	Close() error
}

// CursorSQLEngine opens streaming cursors over SELECT statements.
type CursorSQLEngine interface {
	QueryCursor(ctx context.Context, query string, args ...any) (SQLCursor, error)
}

// PreparedSQL is a parsed, validated statement ready for repeated
// execution with different arguments. Close releases the parser/plan.
type PreparedSQL interface {
	Exec(ctx context.Context, args ...any) (int64, error)
	Query(ctx context.Context, args ...any) (*SQLResult, error)
	// NumInput is the number of positional placeholders (-1 if named).
	NumInput() int
	Close() error
}

// PrepareSQLEngine prepares statements and explains plans.
type PrepareSQLEngine interface {
	Prepare(ctx context.Context, query string) (PreparedSQL, error)
	// Explain returns human-readable plan lines (access path per table:
	// PK lookup / declared index / scan, join strategy, sort/limit).
	Explain(ctx context.Context, query string, args ...any) ([]string, error)
}

// ---- Registries (Phase E) ----
//
// An engine owns per-instance registries (never process-global, so tenants
// and tests cannot leak functions into each other). Register* methods
// return an error on a duplicate or invalid name instead of overwriting.

// SQLScalarFunc is a scalar user function. Args are SQL values
// (nil, bool, int64, float64, string, []byte, time.Time, or the engine's
// Decimal/UUID/JSON value types). Returning (nil, nil) yields SQL NULL.
type SQLScalarFunc func(ctx context.Context, args []any) (any, error)

// SQLAggregateFunc is an aggregate user function: New creates fresh state
// per group, Step folds one row's arguments in, Final produces the value.
type SQLAggregateFunc interface {
	New() any
	Step(state any, args []any) error
	Final(state any) (any, error)
}

// SQLTableFunc is a table-valued function usable in FROM: it returns
// column names and rows. Args are the evaluated call arguments.
type SQLTableFunc func(ctx context.Context, args []any) (columns []string, rows [][]any, err error)

// SQLCollation compares two strings: negative/zero/positive like
// strings.Compare. Used by COLLATE, ORDER BY, GROUP BY and uniqueness
// when a column/expression declares the collation.
type SQLCollation func(a, b string) int

// SQLVirtualTable is a row source usable in FROM/JOIN by name, e.g. over
// a KV plugin, search index, or any Go data. Columns declares the schema
// (name + SQL type name, e.g. "INT", "TEXT"). Scan returns rows aligned
// with Columns; constraints are equality/range predicates the engine
// extracted from WHERE/ON for pushdown (the engine still re-checks the
// full predicate, so ignoring constraints is correct, just slower).
type SQLVirtualTable interface {
	Columns() []SQLColumnDef
	Scan(ctx context.Context, constraints []SQLConstraint) ([][]any, error)
}

// SQLColumnDef declares one column of a virtual table / table function.
type SQLColumnDef struct {
	Name string
	Type string // SQL type name; "" means no affinity
}

// SQLConstraint is one pushed-down predicate: Column Op Value, where Op
// is one of =, <, <=, >, >=.
type SQLConstraint struct {
	Column string
	Op     string
	Value  any
}

// SQLIndexMethod is a pluggable index key encoder. Encode maps a column
// value to the index bucket key fragment; equal values MUST encode
// equally. RangeCapable methods additionally produce order-preserving
// keys usable for range scans.
type SQLIndexMethod interface {
	Encode(value any) (string, error)
	RangeCapable() bool
}

// SQLHookEvent describes a statement or row change for hooks/authorizer.
type SQLHookEvent struct {
	// Kind: "statement", "insert", "update", "delete", "commit", "rollback".
	Kind  string
	Table string // empty for statement/commit/rollback
	Query string // statement text for Kind == "statement"
	Old   Row    // before-image for update/delete
	New   Row    // after-image for insert/update
}

// SQLHook observes statements and row changes (CDC). Returning an error
// from a statement hook vetoes the statement; row hooks run after the row
// change is validated but before the statement's writes are applied, so
// an error aborts (atomically) the statement.
type SQLHook func(ctx context.Context, ev SQLHookEvent) error

// SQLAuthorizer decides whether an action is allowed: action is one of
// "select", "insert", "update", "delete", "create", "drop", "alter",
// "index"; table/column may be empty when not applicable. Returning an
// error denies the statement before it executes.
type SQLAuthorizer func(ctx context.Context, action, table, column string) error

// SQLRegistry is the registration surface of an engine.
type SQLRegistry interface {
	RegisterScalarFunc(name string, fn SQLScalarFunc) error
	RegisterAggregateFunc(name string, fn SQLAggregateFunc) error
	RegisterTableFunc(name string, fn SQLTableFunc) error
	RegisterCollation(name string, fn SQLCollation) error
	RegisterVirtualTable(name string, vt SQLVirtualTable) error
	RegisterIndexMethod(name string, m SQLIndexMethod) error
	RegisterHook(fn SQLHook)
	SetAuthorizer(fn SQLAuthorizer)
}

// NamedArg is re-exported for convenience: named placeholders (:name,
// @name) bind from sql.Named values passed as arguments.
type NamedArg = sql.NamedArg

// SQLDecimal is the exact-decimal value type returned for DECIMAL/NUMERIC
// columns and decimal arithmetic. It is implemented by plugins/sql; the
// interface here lets api consumers format/compare without importing it.
type SQLDecimal interface {
	String() string
	// Float64 is lossy; String is exact.
	Float64() float64
}
