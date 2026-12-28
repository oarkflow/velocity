package sql

import (
	"context"
	"fmt"
	"sync"

	"github.com/oarkflow/velocity/v2/api"
)

// Streaming cursor API.
//
// QueryCursor executes the query with the engine's row limit and
// timeout applied, then delivers rows one at a time. Delivery checks
// context cancellation between rows, so a cancelled context stops
// iteration promptly; Close is idempotent and releases the result.
// Execution itself honors cancellation during scans/joins via ctx.
//
// Honest limit: the planner materializes the (limit-bounded) result
// set before first delivery — this bounds memory by maxRows and gives
// exact ORDER BY/DISTINCT semantics, at the cost of not streaming
// unbounded scans row-by-row from storage. Use LIMIT / WithMaxRows to
// bound memory; the LIMIT-pushdown scan path avoids reading beyond the
// limit from storage.
type cursor struct {
	ctx    context.Context
	cancel context.CancelFunc
	cols   []string
	vals   [][]any
	pos    int
	err    error

	mu     sync.Mutex
	closed bool
}

var _ api.SQLCursor = (*cursor)(nil)

func (e *Engine) QueryCursor(ctx context.Context, query string, args ...any) (api.SQLCursor, error) {
	ctx, cancel := context.WithCancel(ctx)
	_, rs, undos, err := e.runStatement(ctx, query, args, true, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	_ = undos // cursor queries are SELECT/RETURNING-free reads
	return &cursor{ctx: ctx, cancel: cancel, cols: rs.cols, vals: rs.vals}, nil
}

func (c *cursor) Columns() []string {
	out := make([]string, len(c.cols))
	copy(out, c.cols)
	return out
}

func (c *cursor) Next() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.err != nil {
		return false
	}
	if err := c.ctx.Err(); err != nil {
		c.err = err
		return false
	}
	if c.pos >= len(c.vals) {
		return false
	}
	c.pos++
	return true
}

func (c *cursor) Values() []any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pos == 0 || c.pos > len(c.vals) {
		return nil
	}
	out := make([]any, len(c.vals[c.pos-1]))
	copy(out, c.vals[c.pos-1])
	return out
}

func (c *cursor) Row() api.Row {
	vals := c.Values()
	row := make(api.Row, len(c.cols))
	for i, name := range c.cols {
		if _, dup := row[name]; !dup && i < len(vals) {
			row[name] = vals[i]
		}
	}
	return row
}

func (c *cursor) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *cursor) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.cancel()
	c.vals = nil
	return nil
}

// Scan copies the current row into dest pointers (driver-like helper).
func (c *cursor) Scan(dest ...any) error {
	vals := c.Values()
	if vals == nil {
		return fmt.Errorf("sql: Scan called without a current row")
	}
	if len(dest) != len(vals) {
		return fmt.Errorf("sql: Scan expects %d destinations, got %d", len(vals), len(dest))
	}
	for i, d := range dest {
		if err := assignValue(d, vals[i]); err != nil {
			return err
		}
	}
	return nil
}

func assignValue(dest, v any) error {
	switch p := dest.(type) {
	case *any:
		*p = v
	case *string:
		if v == nil {
			*p = ""
		} else {
			*p = fmt.Sprint(v)
		}
	case *int64:
		n, ok := toInt64(v)
		if !ok {
			return fmt.Errorf("sql: cannot scan %T into *int64", v)
		}
		*p = n
	case *int:
		n, ok := toInt64(v)
		if !ok {
			return fmt.Errorf("sql: cannot scan %T into *int", v)
		}
		*p = int(n)
	case *float64:
		f, ok := numeric(v)
		if !ok {
			return fmt.Errorf("sql: cannot scan %T into *float64", v)
		}
		*p = f
	case *bool:
		b, ok := v.(bool)
		if !ok {
			return fmt.Errorf("sql: cannot scan %T into *bool", v)
		}
		*p = b
	case *[]byte:
		switch t := v.(type) {
		case []byte:
			*p = t
		case string:
			*p = []byte(t)
		case nil:
			*p = nil
		default:
			return fmt.Errorf("sql: cannot scan %T into *[]byte", v)
		}
	default:
		return fmt.Errorf("sql: unsupported Scan destination %T", dest)
	}
	return nil
}
