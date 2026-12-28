package sql

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sqlparser "github.com/oarkflow/sqlparser"
	"github.com/oarkflow/sqlparser/ast"

	"github.com/oarkflow/velocity/v2/api"
)

// Engine implements api.SQLEngine atop an api.KVService.
//
// Concurrency: statements run in parallel. The upstream sqlparser's
// ParseStatement returns its pooled Parser (and arena) to the pool before
// the caller reads the AST, so this engine never uses it: each statement
// checks out its own *sqlparser.Parser from a pool and holds it for the
// whole parse-through-execute window, returning it only afterwards.
// Prepared statements and the plan cache hold their parser for the AST's
// lifetime. There is no global parse mutex.
//
// Within one Engine, write statements are serialized against each other
// and against readers (statement-level isolation); readers run in
// parallel. Transactions apply writes immediately with an undo log (no
// isolation from other transactions — documented in tx.go).
type Engine struct {
	kv     api.KVService
	tracer api.TracingService

	reg   *registries
	regMu sync.RWMutex
	opts  engineOptions

	rwMu sync.RWMutex // writers exclusive, readers shared

	schemaMu    sync.Mutex
	schemaCache map[string]*schemaCacheEntry

	planMu    sync.Mutex
	planCache map[string]*planEntry
	planOrder []string

	lastID    atomic.Int64
	hasLastID atomic.Bool
}

type engineOptions struct {
	autoIndexes    bool
	maxRows        int64
	queryTimeout   time.Duration
	schemaCacheTTL time.Duration
	planCacheSize  int
	foreignKeys    bool
}

// Option configures an Engine. Every parameter is configurable.
type Option func(*engineOptions)

// WithAutoIndexes restores the legacy policy of indexing every column of
// newly created tables (write amplification in exchange for never
// declaring an index). Default false: declared indexes only.
func WithAutoIndexes(v bool) Option { return func(o *engineOptions) { o.autoIndexes = v } }

// WithMaxRows caps result rows per query/cursor (0 = unlimited).
// Exceeding it is an error, never silent truncation.
func WithMaxRows(n int64) Option { return func(o *engineOptions) { o.maxRows = n } }

// WithQueryTimeout bounds statement execution time (0 = no timeout).
func WithQueryTimeout(d time.Duration) Option {
	return func(o *engineOptions) { o.queryTimeout = d }
}

// WithSchemaCacheTTL bounds how long a cached schema may be served
// without re-reading KV (DDL through this engine invalidates instantly).
// Negative disables the cache. Default 5s.
func WithSchemaCacheTTL(d time.Duration) Option {
	return func(o *engineOptions) { o.schemaCacheTTL = d }
}

// WithPlanCacheSize bounds cached parsed plans (0 disables). Default 128.
func WithPlanCacheSize(n int) Option { return func(o *engineOptions) { o.planCacheSize = n } }

// WithForeignKeys toggles FK enforcement. Default true.
func WithForeignKeys(v bool) Option { return func(o *engineOptions) { o.foreignKeys = v } }

func NewEngine(kv api.KVService, opts ...Option) *Engine {
	o := engineOptions{
		schemaCacheTTL: 5 * time.Second,
		planCacheSize:  128,
		foreignKeys:    true,
	}
	for _, fn := range opts {
		fn(&o)
	}
	return &Engine{
		kv:          kv,
		reg:         newRegistries(),
		opts:        o,
		schemaCache: map[string]*schemaCacheEntry{},
		planCache:   map[string]*planEntry{},
	}
}

func (e *Engine) SetTracer(t api.TracingService) { e.tracer = t }

func queryType(query string) string {
	fields := strings.Fields(query)
	if len(fields) == 0 {
		return "unknown"
	}
	return strings.ToUpper(fields[0])
}

var _ api.SQLEngine = (*Engine)(nil)
var _ api.OrderedSQLEngine = (*Engine)(nil)
var _ api.CursorSQLEngine = (*Engine)(nil)
var _ api.PrepareSQLEngine = (*Engine)(nil)

// parserPool holds per-statement parsers. A parser is checked out for
// the entire time its AST is read — this is what replaces the old global
// parseMu (see Engine doc).
var parserPool = sync.Pool{
	New: func() any { return sqlparser.NewString("") },
}

func checkoutParser(query string) (*sqlparser.Parser, ast.Statement, error) {
	p := parserPool.Get().(*sqlparser.Parser)
	p.Reset([]byte(query))
	stmt, err := p.Next()
	if err != nil {
		parserPool.Put(p)
		return nil, nil, fmt.Errorf("sql: parse error: %w", err)
	}
	if stmt == nil {
		parserPool.Put(p)
		return nil, nil, fmt.Errorf("sql: empty statement")
	}
	// Reject trailing garbage / multiple statements in one call.
	extra, err := p.Next()
	if err != nil {
		parserPool.Put(p)
		return nil, nil, fmt.Errorf("sql: parse error: %w", err)
	}
	if extra != nil {
		parserPool.Put(p)
		return nil, nil, fmt.Errorf("sql: multiple statements in one call are not supported; execute them separately")
	}
	return p, stmt, nil
}

func releaseParser(p *sqlparser.Parser) {
	if p != nil {
		parserPool.Put(p)
	}
}

// planEntry is a cached parse: the parser stays checked out while the
// entry lives, so the AST arena is never reset under a reader.
type planEntry struct {
	parser     *sqlparser.Parser
	stmt       ast.Statement
	prep       *preprocessed
	params     []*ast.Param
	numInput   int
	namedInput bool
}

func (e *Engine) getPlan(query string) (*planEntry, bool, error) {
	// Returns (entry, cached, err). Uncached entries must be released by
	// the caller via releasePlan.
	if e.opts.planCacheSize > 0 {
		e.planMu.Lock()
		if ent, ok := e.planCache[query]; ok {
			e.planMu.Unlock()
			return ent, true, nil
		}
		e.planMu.Unlock()
	}
	prep, err := preprocessForEngine(e, query)
	if err != nil {
		return nil, false, err
	}
	p, stmt, err := checkoutParser(prep.sql)
	if err != nil {
		return nil, false, err
	}
	ent := &planEntry{parser: p, stmt: stmt, prep: prep}
	ent.params, ent.numInput, ent.namedInput = collectParams(stmt)
	if e.opts.planCacheSize > 0 {
		e.planMu.Lock()
		if existing, ok := e.planCache[query]; ok {
			e.planMu.Unlock()
			releaseParser(p)
			return existing, true, nil
		}
		for len(e.planCache) >= e.opts.planCacheSize && len(e.planOrder) > 0 {
			oldest := e.planOrder[0]
			e.planOrder = e.planOrder[1:]
			if old, ok := e.planCache[oldest]; ok {
				delete(e.planCache, oldest)
				releaseParser(old.parser)
			}
		}
		e.planCache[query] = ent
		e.planOrder = append(e.planOrder, query)
		e.planMu.Unlock()
		return ent, true, nil
	}
	return ent, false, nil
}

func (e *Engine) releasePlan(ent *planEntry, cached bool) {
	if !cached && ent != nil {
		releaseParser(ent.parser)
	}
}

// schema cache
type schemaCacheEntry struct {
	schema *Schema
	at     time.Time
}

func tenantKey(ctx context.Context, table string) string {
	if t, ok := api.TenantFromContext(ctx); ok {
		return t + "\x00" + table
	}
	return "\x00" + table
}

func (e *Engine) loadSchemaCached(ctx context.Context, table string) (*Schema, error) {
	if e.opts.schemaCacheTTL < 0 {
		return loadSchemaRaw(ctx, e.kv, table)
	}
	key := tenantKey(ctx, table)
	e.schemaMu.Lock()
	if ent, ok := e.schemaCache[key]; ok {
		if e.opts.schemaCacheTTL == 0 || time.Since(ent.at) < e.opts.schemaCacheTTL {
			s := ent.schema
			e.schemaMu.Unlock()
			return s, nil
		}
		delete(e.schemaCache, key)
	}
	e.schemaMu.Unlock()
	s, err := loadSchemaRaw(ctx, e.kv, table)
	if err != nil {
		return nil, err
	}
	e.schemaMu.Lock()
	e.schemaCache[key] = &schemaCacheEntry{schema: s, at: time.Now()}
	e.schemaMu.Unlock()
	return s, nil
}

func (e *Engine) invalidateSchema(ctx context.Context, table string) {
	e.schemaMu.Lock()
	delete(e.schemaCache, tenantKey(ctx, table))
	e.schemaMu.Unlock()
}

// LastInsertID returns the last auto-increment id generated by this engine.
func (e *Engine) LastInsertID() (int64, bool) {
	return e.lastID.Load(), e.hasLastID.Load()
}

func (e *Engine) setLastID(id int64) {
	e.lastID.Store(id)
	e.hasLastID.Store(true)
}

// Analyze recomputes planner statistics (row count, per-column distinct
// counts) for a table and persists them in its schema.
func (e *Engine) Analyze(ctx context.Context, table string) error {
	sess := newSession(e, ctx, "ANALYZE "+table, nil)
	ctx = sess.ctx
	e.rwMu.Lock()
	defer e.rwMu.Unlock()
	schema, err := loadSchemaRaw(ctx, e.kv, table)
	if err != nil {
		return err
	}
	distinct := map[string]map[string]bool{}
	for _, c := range schema.Columns {
		distinct[c.Name] = map[string]bool{}
	}
	var count int64
	err = scanTableRows(ctx, e.kv, schema, func(_ string, row api.Row) (bool, error) {
		count++
		for _, c := range schema.Columns {
			distinct[c.Name][valueKey(row[c.Name])] = true
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	schema.RowCount = count
	schema.Distinct = map[string]int64{}
	for name, set := range distinct {
		schema.Distinct[name] = int64(len(set))
	}
	return saveSchema(ctx, e.kv, schema)
}

func (e *Engine) Begin(ctx context.Context) (api.Tx, error) {
	return newTx(e, ctx), nil
}

// Explain returns plan lines for a statement without executing it.
func (e *Engine) Explain(ctx context.Context, query string, args ...any) ([]string, error) {
	ent, cached, err := e.getPlan(query)
	if err != nil {
		return nil, err
	}
	defer e.releasePlan(ent, cached)
	sess := newSession(e, ctx, query, args)
	sess.prep = ent.prep
	if err := sess.bindParams(ent); err != nil {
		return nil, err
	}
	e.rwMu.RLock()
	defer e.rwMu.RUnlock()
	return explainStatement(sess.ctx, e.kv, ent.stmt)
}
