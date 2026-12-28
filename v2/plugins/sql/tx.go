package sql

import (
	"context"
	"fmt"
	"sync"

	"github.com/oarkflow/velocity/v2/api"
)

// Transactions.
//
// A tx is an undo log over the KV store: each statement executes
// immediately (and atomically — a failed statement leaves no partial
// writes and does not poison the transaction), recording before-image
// undo closures. Rollback replays them in reverse, each with its own
// statement context (tenant). SAVEPOINT / ROLLBACK TO / RELEASE work.
//
// Isolation, stated plainly: no snapshot isolation, no cross-statement
// locking. Statements see the latest data plus their own writes;
// concurrent transactions on the same rows are last-writer-wins and a
// rollback may restore a before-image over a concurrent commit.
// Statement atomicity within one Engine IS guaranteed (writer mutex).
type tx struct {
	eng *Engine

	mu         sync.Mutex
	undos      []txUndo
	savepoints map[string]int
	done       bool
	tenantCtx  context.Context
}

type txUndo struct {
	ctx  context.Context
	undo undoFn
}

var _ api.Tx = (*tx)(nil)

func newTx(e *Engine, ctx context.Context) *tx {
	return &tx{eng: e, savepoints: map[string]int{}, tenantCtx: ctx}
}

func (t *tx) recordUndos(ctx context.Context, undos []undoFn) {
	if len(undos) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, u := range undos {
		t.undos = append(t.undos, txUndo{ctx: ctx, undo: u})
	}
}

func (t *tx) checkActive() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return fmt.Errorf("sql: transaction already finished")
	}
	return nil
}

func (t *tx) Exec(ctx context.Context, query string, args ...any) (int64, error) {
	if err := t.checkActive(); err != nil {
		return 0, err
	}
	n, _, undos, err := t.eng.runStatement(ctx, query, args, false, t)
	if err != nil {
		return 0, err
	}
	t.recordUndos(ctx, undos)
	return n, nil
}

func (t *tx) Query(ctx context.Context, query string, args ...any) ([]api.Row, error) {
	if err := t.checkActive(); err != nil {
		return nil, err
	}
	_, rs, undos, err := t.eng.runStatement(ctx, query, args, true, t)
	if err != nil {
		return nil, err
	}
	t.recordUndos(ctx, undos)
	return rs.rows(), nil
}

// QueryOrdered preserves column order/duplicates (driver path).
func (t *tx) QueryOrdered(ctx context.Context, query string, args ...any) (*api.SQLResult, error) {
	if err := t.checkActive(); err != nil {
		return nil, err
	}
	_, rs, undos, err := t.eng.runStatement(ctx, query, args, true, t)
	if err != nil {
		return nil, err
	}
	t.recordUndos(ctx, undos)
	return rs.toAPI(), nil
}

func (t *tx) savepoint(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.savepoints[name] = len(t.undos)
}

func (t *tx) releaseSavepoint(name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.savepoints[name]; !ok {
		return fmt.Errorf("sql: no such savepoint: %q", name)
	}
	delete(t.savepoints, name)
	return nil
}

func (t *tx) rollbackToSavepoint(ctx context.Context, name string) error {
	t.mu.Lock()
	mark, ok := t.savepoints[name]
	if !ok {
		t.mu.Unlock()
		return fmt.Errorf("sql: no such savepoint: %q", name)
	}
	pending := t.undos[mark:]
	t.undos = t.undos[:mark]
	t.mu.Unlock()
	var firstErr error
	for i := len(pending) - 1; i >= 0; i-- {
		if err := pending[i].undo(pending[i].ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (t *tx) Commit() error {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return fmt.Errorf("sql: transaction already finished")
	}
	t.done = true
	ctx := t.tenantCtx
	t.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return t.eng.runHooks(ctx, api.SQLHookEvent{Kind: "commit"})
}

func (t *tx) Rollback() error {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return fmt.Errorf("sql: transaction already finished")
	}
	t.done = true
	pending := t.undos
	t.undos = nil
	ctx := t.tenantCtx
	t.mu.Unlock()
	var firstErr error
	for i := len(pending) - 1; i >= 0; i-- {
		if err := pending[i].undo(pending[i].ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := t.eng.runHooks(ctx, api.SQLHookEvent{Kind: "rollback"}); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
