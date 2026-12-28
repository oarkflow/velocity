package sql

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestExprEvaluator(t *testing.T) {
	e, ctx := p0Engine(t)
	mustExec(t, e, `UPDATE t SET age = age + 1 WHERE id = 1`)
	if rows := qrows(t, e, ctx, `SELECT age FROM t WHERE id=1`); rows[0]["age"] != int64(31) {
		t.Errorf("age=age+1: %v", rows)
	}
	rows := qrows(t, e, ctx, `SELECT 2+3*4 AS a, 10/4 AS b, 10.0/4 AS c, 'x'||'y' AS d, CAST('42' AS INT) AS f, CASE age WHEN 31 THEN 'yes' ELSE 'no' END AS g FROM t WHERE id=1`)
	r := rows[0]
	if r["a"] != int64(14) || r["b"] != int64(2) || r["c"] != 2.5 || r["d"] != "xy" || r["f"] != int64(42) || r["g"] != "yes" {
		t.Errorf("expressions: %v", r)
	}
	rows = qrows(t, e, ctx, `SELECT NULLIF(1,1) AS a, COALESCE(NULL, 7) AS b, ABS(-5) AS c, LENGTH('hello') AS d`)
	if rows[0]["a"] != nil || rows[0]["b"] != int64(7) || rows[0]["c"] != int64(5) || rows[0]["d"] != int64(5) {
		t.Errorf("scalar functions: %v", rows[0])
	}
}

func TestTypedValues(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE ty (id INT PRIMARY KEY, price DECIMAL(10,2), ts TIMESTAMP, data BLOB, doc JSON, uid UUID, flag BOOLEAN)`)
	mustExec(t, e, `INSERT INTO ty VALUES (1, 19.99, '2026-01-02 03:04:05', X'DEADBEEF', '{"a": 1}', '550e8400-e29b-41d4-a716-446655440000', true)`)
	rows := qrows(t, e, ctx, `SELECT price, price * 3 AS total, ts, data, doc, uid, flag FROM ty WHERE id=1`)
	r := rows[0]
	if fmt.Sprint(r["price"]) != "19.99" || fmt.Sprint(r["total"]) != "59.97" {
		t.Errorf("decimal exactness: price=%v total=%v", r["price"], r["total"])
	}
	if _, ok := r["ts"].(time.Time); !ok {
		t.Errorf("timestamp type: %T", r["ts"])
	}
	if b, ok := r["data"].([]byte); !ok || len(b) != 4 || b[0] != 0xDE {
		t.Errorf("blob: %#v", r["data"])
	}
	if fmt.Sprint(r["uid"]) != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("uuid: %v", r["uid"])
	}
	if r["flag"] != true {
		t.Errorf("bool: %#v", r["flag"])
	}
	rows = qrows(t, e, ctx, `SELECT doc->>'a' AS a FROM ty WHERE id=1`)
	if fmt.Sprint(rows[0]["a"]) != "1" {
		t.Errorf("json ->>: %v", rows[0])
	}
	xerr(t, e, ctx, `INSERT INTO ty (id, price) VALUES (2, 123456789.123)`) // precision/scale
	xerr(t, e, ctx, `INSERT INTO ty (id, uid) VALUES (2, 'not-a-uuid')`)
	xerr(t, e, ctx, `INSERT INTO ty (id, doc) VALUES (2, '{invalid')`)
}

func TestDeclaredIndexesExplainAnalyze(t *testing.T) {
	e, ctx := p0Engine(t)
	// No auto-index: equality on email scans until declared.
	lines, err := e.Explain(ctx, `SELECT id FROM t WHERE email = 'a@x'`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "SCAN") {
		t.Errorf("expected SCAN before CREATE INDEX: %v", lines)
	}
	mustExec(t, e, `CREATE INDEX idx_email ON t(email)`)
	lines, err = e.Explain(ctx, `SELECT id FROM t WHERE email = 'a@x'`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "idx_email") {
		t.Errorf("expected index plan: %v", lines)
	}
	lines, _ = e.Explain(ctx, `SELECT id FROM t WHERE id = 1`)
	if !strings.Contains(strings.Join(lines, "\n"), "PK") {
		t.Errorf("expected PK lookup plan: %v", lines)
	}
	mustExec(t, e, `ANALYZE t`)
	// Composite + partial + expression indexes.
	mustExec(t, e, `CREATE INDEX idx_age_score ON t(age, score)`)
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE age = 30 AND score > 15`); len(rows) != 1 {
		t.Errorf("composite index query: %v", rows)
	}
	mustExec(t, e, `CREATE UNIQUE INDEX idx_partial ON t(email) WHERE score > 100`)
	mustExec(t, e, `INSERT INTO t VALUES (6,'fred',50,'a@x',200)`)
	xerr(t, e, ctx, `INSERT INTO t VALUES (7,'gina',50,'a@x',300)`) // partial unique
	mustExec(t, e, `CREATE INDEX idx_lower ON t(LOWER(name))`)
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE LOWER(name) = 'alice'`); len(rows) != 1 {
		t.Errorf("expression index query: %v", rows)
	}
	mustExec(t, e, `DROP INDEX idx_lower`)
}

func TestPreparedAndCursor(t *testing.T) {
	e, ctx := p0Engine(t)
	prep, err := e.Prepare(ctx, `SELECT name FROM t WHERE id = ?`)
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	if prep.NumInput() != 1 {
		t.Errorf("NumInput=%d want 1", prep.NumInput())
	}
	rs, err := prep.Query(ctx, 2)
	if err != nil || len(rs.Values) != 1 || rs.Values[0][0] != "bob" {
		t.Errorf("prepared query: %+v %v", rs, err)
	}
	if _, err := e.Prepare(ctx, `SELECT nope FROM t`); err == nil {
		t.Errorf("Prepare must validate columns")
	}
	cur, err := e.QueryCursor(ctx, `SELECT id FROM t ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for cur.Next() {
		count++
	}
	if count != 5 || cur.Err() != nil {
		t.Errorf("cursor count=%d err=%v", count, cur.Err())
	}
	if err := cur.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cur.Close(); err != nil {
		t.Errorf("cursor Close must be idempotent: %v", err)
	}
	// Cancellation.
	cctx, cancel := context.WithCancel(ctx)
	cur2, err := e.QueryCursor(cctx, `SELECT id FROM t ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	cur2.Next()
	cancel()
	if cur2.Next() {
		t.Errorf("cancelled cursor must stop")
	}
	if cur2.Err() == nil {
		t.Errorf("cancelled cursor must report Err")
	}
	cur2.Close()
}

func TestJoinsRightFullCross(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE a (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `CREATE TABLE b (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `INSERT INTO a VALUES (1,7),(2,8)`)
	mustExec(t, e, `INSERT INTO b VALUES (9,7),(10,11)`)
	if rows := qrows(t, e, ctx, `SELECT a.id AS aid, b.id AS bid FROM a RIGHT JOIN b ON a.x=b.x`); len(rows) != 2 {
		t.Errorf("RIGHT JOIN: %v", rows)
	}
	if rows := qrows(t, e, ctx, `SELECT a.id AS aid, b.id AS bid FROM a FULL JOIN b ON a.x=b.x`); len(rows) != 3 {
		t.Errorf("FULL JOIN: %v", rows)
	}
	if rows := qrows(t, e, ctx, `SELECT a.id AS aid FROM a CROSS JOIN b`); len(rows) != 4 {
		t.Errorf("CROSS JOIN: %v", rows)
	}
}

func TestWindowFunctions(t *testing.T) {
	e, ctx := p0Engine(t)
	rows := qrows(t, e, ctx, `SELECT id, RANK() OVER (ORDER BY score DESC) AS r, LAG(score) OVER (ORDER BY id) AS prev FROM t ORDER BY id`)
	if rows[0]["r"] != int64(5) || rows[0]["prev"] != nil || rows[1]["prev"] != int64(10) {
		t.Errorf("window rank/lag: %v", rows)
	}
	rows = qrows(t, e, ctx, `SELECT id, SUM(score) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS run FROM t ORDER BY id`)
	if rows[4]["run"] != int64(150) {
		t.Errorf("window frame running sum: %v", rows)
	}
}

// ---- Phase E registries ----

type kvVTab struct{ kv *memKV }

func (v *kvVTab) Columns() []api.SQLColumnDef {
	return []api.SQLColumnDef{{Name: "k", Type: "TEXT"}, {Name: "v", Type: "TEXT"}}
}

func (v *kvVTab) Scan(ctx context.Context, constraints []api.SQLConstraint) ([][]any, error) {
	v.kv.mu.Lock()
	defer v.kv.mu.Unlock()
	var rows [][]any
	for k, val := range v.kv.data {
		if strings.HasPrefix(k, "app/") {
			rows = append(rows, []any{strings.TrimPrefix(k, "app/"), string(val)})
		}
	}
	return rows, nil
}

type productAgg struct{}

func (productAgg) New() any { return int64(1) }
func (productAgg) Step(state any, args []any) error {
	return nil // replaced below via closure type
}
func (productAgg) Final(state any) (any, error) { return state, nil }

type lowerIndexMethod struct{}

func (lowerIndexMethod) Encode(v any) (string, error) {
	return strings.ToLower(fmt.Sprint(v)), nil
}
func (lowerIndexMethod) RangeCapable() bool { return false }

func TestRegistries(t *testing.T) {
	ctx := context.Background()
	kv := newMemKV()
	e := NewEngine(kv)
	mustExec(t, e, `CREATE TABLE t (id INT PRIMARY KEY, name TEXT, v INT)`)
	mustExec(t, e, `INSERT INTO t VALUES (1,'alice',3),(2,'Bob',4)`)

	// Scalar function.
	if err := e.RegisterScalarFunc("shout", func(ctx context.Context, args []any) (any, error) {
		return strings.ToUpper(fmt.Sprint(args[0])) + "!", nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.RegisterScalarFunc("shout", func(ctx context.Context, args []any) (any, error) { return nil, nil }); err == nil {
		t.Errorf("duplicate scalar registration must error")
	}
	if rows := qrows(t, e, ctx, `SELECT shout(name) AS s FROM t WHERE id=1`); rows[0]["s"] != "ALICE!" {
		t.Errorf("scalar fn: %v", rows)
	}

	// Aggregate function.
	if err := e.RegisterAggregateFunc("product", &aggImpl{
		newFn:  func() any { return int64(1) },
		stepFn: func(state any, args []any) (any, error) { n, _ := toInt64(args[0]); return state.(int64) * n, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if rows := qrows(t, e, ctx, `SELECT product(v) AS p FROM t`); rows[0]["p"] != int64(12) {
		t.Errorf("aggregate fn: %v", rows)
	}

	// Table function.
	if err := e.RegisterTableFunc("pair", func(ctx context.Context, args []any) ([]string, [][]any, error) {
		return []string{"n"}, [][]any{{args[0]}, {args[1]}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if rows := qrows(t, e, ctx, `SELECT n FROM pair(10, 20) ORDER BY n`); len(rows) != 2 {
		t.Errorf("table fn: %v", rows)
	}
	if rows := qrows(t, e, ctx, `SELECT generate_series FROM generate_series(1, 3)`); len(rows) != 3 {
		t.Errorf("generate_series: %v", rows)
	}

	// Collation.
	if err := e.RegisterCollation("rev", func(a, b string) int { return strings.Compare(b, a) }); err != nil {
		t.Fatal(err)
	}
	rows := qrows(t, e, ctx, `SELECT name FROM t ORDER BY name COLLATE rev`)
	if rows[0]["name"] != "alice" {
		t.Errorf("collation rev order: %v", rows)
	}
	rows = qrows(t, e, ctx, `SELECT name FROM t WHERE name = 'ALICE' COLLATE nocase`)
	if len(rows) != 1 {
		t.Errorf("nocase collation: %v", rows)
	}

	// Virtual table over KV-like source.
	kv.mu.Lock()
	kv.data["app/alpha"] = []byte("1")
	kv.data["app/beta"] = []byte("2")
	kv.mu.Unlock()
	if err := e.RegisterVirtualTable("app_kv", &kvVTab{kv: kv}); err != nil {
		t.Fatal(err)
	}
	rows = qrows(t, e, ctx, `SELECT k, v FROM app_kv WHERE k = 'alpha'`)
	if len(rows) != 1 || rows[0]["v"] != "1" {
		t.Errorf("vtab: %v", rows)
	}
	rows = qrows(t, e, ctx, `SELECT t.name AS name, app_kv.v AS value FROM t JOIN app_kv ON app_kv.k = 'beta' WHERE t.id = 1`)
	if len(rows) != 1 {
		t.Errorf("vtab join: %v", rows)
	}

	// Index method.
	if err := e.RegisterIndexMethod("lower", lowerIndexMethod{}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, e, `CREATE INDEX idx_name_lower ON t(name) USING lower`)
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE name = 'Bob'`); len(rows) != 1 {
		t.Errorf("index method lookup: %v", rows)
	}
	// Index candidates are always re-checked against WHERE: binary
	// equality 'bob' != 'Bob' even though the method bucket matches.
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE name = 'bob'`); len(rows) != 0 {
		t.Errorf("index method parity: %v", rows)
	}

	// Hooks + authorizer.
	var events []string
	e.RegisterHook(func(ctx context.Context, ev api.SQLHookEvent) error {
		events = append(events, ev.Kind+":"+ev.Table)
		return nil
	})
	mustExec(t, e, `INSERT INTO t VALUES (3,'carol',5)`)
	found := false
	for _, ev := range events {
		if ev == "insert:t" {
			found = true
		}
	}
	if !found {
		t.Errorf("hook events: %v", events)
	}
	e.SetAuthorizer(func(ctx context.Context, action, table, column string) error {
		if action == "delete" {
			return fmt.Errorf("deletes denied")
		}
		return nil
	})
	xerr(t, e, ctx, `DELETE FROM t WHERE id = 3`)
	e.SetAuthorizer(nil)
	mustExec(t, e, `DELETE FROM t WHERE id = 3`)
}

type aggImpl struct {
	newFn  func() any
	stepFn func(state any, args []any) (any, error)
	state  any
}

func (a *aggImpl) New() any { return &aggImpl{newFn: a.newFn, stepFn: a.stepFn, state: a.newFn()} }
func (a *aggImpl) Step(state any, args []any) error {
	impl := state.(*aggImpl)
	next, err := impl.stepFn(impl.state, args)
	impl.state = next
	return err
}
func (a *aggImpl) Final(state any) (any, error) { return state.(*aggImpl).state, nil }

func TestParallelStatements(t *testing.T) {
	e, ctx := p0Engine(t)
	mustExec(t, e, `CREATE INDEX idx_t_email ON t(email)`)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				rows, err := e.Query(ctx, `SELECT id, UPPER(name) AS u FROM t WHERE email = ? ORDER BY id`, "a@x")
				if err != nil {
					errs <- err
					return
				}
				if len(rows) != 2 {
					errs <- fmt.Errorf("rows=%d", len(rows))
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestLegacyMigrationAndAutoIndexCompat(t *testing.T) {
	ctx := context.Background()
	kv := newMemKV()
	// Simulate a pre-2.1 table: schema Version 0, row JSON, old-style
	// auto-index entry (must be ignored/migrated, not trusted).
	kv.data["sql/legacy/schema"] = []byte(`{"table":"legacy","columns":[{"name":"id","type":"INT","primary_key":true,"not_null":true},{"name":"city","type":"TEXT"}],"pk_order":["id"]}`)
	kv.data["sql/legacy/row/i:1"] = []byte(`{"id":1,"city":"reno"}`)
	kv.data["sql/legacy/row/i:2"] = []byte(`{"id":2,"city":"nyc"}`)
	e := NewEngine(kv)
	rows := qrows(t, e, ctx, `SELECT id FROM legacy WHERE city = 'reno'`)
	if len(rows) != 1 {
		t.Fatalf("legacy scan: %v", rows)
	}
	mustExec(t, e, `INSERT INTO legacy VALUES (3, 'reno')`) // triggers migration
	rows = qrows(t, e, ctx, `SELECT id FROM legacy WHERE city = 'reno' ORDER BY id`)
	if len(rows) != 2 {
		t.Errorf("legacy after migration: %v", rows)
	}
	// Compat auto-index option.
	e2 := NewEngine(newMemKV(), WithAutoIndexes(true))
	mustExec(t, e2, `CREATE TABLE u (id INT PRIMARY KEY, city TEXT)`)
	mustExec(t, e2, `INSERT INTO u VALUES (1,'reno')`)
	lines, err := e2.Explain(ctx, `SELECT id FROM u WHERE city = 'reno'`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "INDEX") {
		t.Errorf("auto-index compat plan: %v", lines)
	}
}

func TestSavepointsAndViewsAndAlter(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE t (id INT PRIMARY KEY, v INT)`)
	tx, _ := e.Begin(ctx)
	tx.Exec(ctx, `INSERT INTO t VALUES (1, 10)`)
	tx.Exec(ctx, `SAVEPOINT s1`)
	tx.Exec(ctx, `INSERT INTO t VALUES (2, 20)`)
	tx.Exec(ctx, `ROLLBACK TO SAVEPOINT s1`)
	tx.Exec(ctx, `INSERT INTO t VALUES (3, 30)`)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM t ORDER BY id`); len(rows) != 2 {
		t.Errorf("savepoint result: %v", rows)
	}
	mustExec(t, e, `CREATE VIEW tv AS SELECT id, v * 2 AS dv FROM t`)
	if rows := qrows(t, e, ctx, `SELECT dv FROM tv WHERE id = 3`); rows[0]["dv"] != int64(60) {
		t.Errorf("view: %v", rows)
	}
	mustExec(t, e, `ALTER TABLE t ADD COLUMN w TEXT DEFAULT 'x'`)
	if rows := qrows(t, e, ctx, `SELECT w FROM t WHERE id = 1`); rows[0]["w"] != "x" {
		t.Errorf("alter add column default: %v", rows)
	}
	mustExec(t, e, `ALTER TABLE t DROP COLUMN w`)
	qerr(t, e, ctx, `SELECT w FROM t`)
}
