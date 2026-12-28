package sql

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
)

// Regression tests for every probe-confirmed P0 in
// velocity-v2-audit/report-sql.md §1. Numbering matches the report.

func p0Engine(t *testing.T) (*Engine, context.Context) {
	t.Helper()
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE t (id INT PRIMARY KEY, name TEXT, age INT, email TEXT, score INT)`)
	mustExec(t, e, `INSERT INTO t VALUES (1,'alice',30,'a@x',10),(2,'bob',NULL,'b@x',20),(3,'carol',40,'a@x',30),(4,'dan',NULL,'d@x',40),(5,'erin',30,'e@x',50)`)
	return e, ctx
}

func qrows(t *testing.T, e *Engine, ctx context.Context, q string, args ...any) []api.Row {
	t.Helper()
	rows, err := e.Query(ctx, q, args...)
	if err != nil {
		t.Fatalf("query %q: %v", q, err)
	}
	return rows
}

func qerr(t *testing.T, e *Engine, ctx context.Context, q string, args ...any) {
	t.Helper()
	if _, err := e.Query(ctx, q, args...); err == nil {
		t.Errorf("query %q must error", q)
	}
}

func xerr(t *testing.T, e *Engine, ctx context.Context, q string, args ...any) {
	t.Helper()
	if _, err := e.Exec(ctx, q, args...); err == nil {
		t.Errorf("exec %q must error", q)
	}
}

// P0-1 DISTINCT/HAVING/window/FOR UPDATE
func TestP0_1_DistinctHavingWindowLock(t *testing.T) {
	e, ctx := p0Engine(t)
	if rows := qrows(t, e, ctx, `SELECT DISTINCT email FROM t`); len(rows) != 4 {
		t.Errorf("DISTINCT email: %d rows, want 4", len(rows))
	}
	if rows := qrows(t, e, ctx, `SELECT email, COUNT(*) AS c FROM t GROUP BY email HAVING COUNT(*) > 100`); len(rows) != 0 {
		t.Errorf("HAVING: %d rows, want 0", len(rows))
	}
	rows := qrows(t, e, ctx, `SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS rn FROM t ORDER BY id`)
	if len(rows) != 5 || rows[0]["rn"] != int64(1) || rows[4]["rn"] != int64(5) {
		t.Errorf("window ROW_NUMBER: %v", rows)
	}
	qerr(t, e, ctx, `SELECT id FROM t FOR UPDATE`)
}

// P0-2 UPDATE/DELETE LIMIT/ORDER BY/RETURNING
func TestP0_2_UpdateDeleteLimit(t *testing.T) {
	e, ctx := p0Engine(t)
	n, err := e.Exec(ctx, `UPDATE t SET score = 0 ORDER BY id LIMIT 1`)
	if err != nil || n != 1 {
		t.Fatalf("UPDATE LIMIT: n=%d err=%v", n, err)
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE score = 0`); len(rows) != 1 {
		t.Errorf("UPDATE LIMIT updated %d rows, want 1", len(rows))
	}
	n, err = e.Exec(ctx, `DELETE FROM t WHERE age IS NULL LIMIT 1`)
	if err != nil || n != 1 {
		t.Fatalf("DELETE LIMIT: n=%d err=%v", n, err)
	}
	rs, err := e.QueryOrdered(ctx, `DELETE FROM t WHERE id = 5 RETURNING id, name`)
	if err != nil || len(rs.Values) != 1 || rs.Values[0][1] != "erin" {
		t.Errorf("DELETE RETURNING: %+v err=%v", rs, err)
	}
}

// P0-3 NULL three-valued logic incl JOIN ON, NOT IN
func TestP0_3_NullLogic(t *testing.T) {
	e, ctx := p0Engine(t)
	cases := map[string]int{
		`SELECT id FROM t WHERE age = NULL`:            0,
		`SELECT id FROM t WHERE age <> NULL`:           0,
		`SELECT id FROM t WHERE NOT (age = 30)`:        1, // only carol(40)
		`SELECT id FROM t WHERE age NOT IN (30, NULL)`: 0,
		`SELECT id FROM t WHERE age IN (30, NULL)`:     2,
		`SELECT id FROM t WHERE age IS NULL`:           2,
		`SELECT id FROM t WHERE age IS NOT NULL`:       3,
	}
	for q, want := range cases {
		if rows := qrows(t, e, ctx, q); len(rows) != want {
			t.Errorf("%q: %d rows, want %d", q, len(rows), want)
		}
	}
	mustExec(t, e, `CREATE TABLE a (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `CREATE TABLE b (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `INSERT INTO a VALUES (1,NULL),(2,7)`)
	mustExec(t, e, `INSERT INTO b VALUES (8,NULL),(9,7)`)
	if rows := qrows(t, e, ctx, `SELECT a.id AS aid, b.id AS bid FROM a JOIN b ON a.x = b.x`); len(rows) != 1 || rows[0]["aid"] != int64(2) {
		t.Errorf("JOIN NULL=NULL must not match: %v", rows)
	}
}

// P0-4 unknown/ambiguous/misqualified columns
func TestP0_4_UnknownColumns(t *testing.T) {
	e, ctx := p0Engine(t)
	qerr(t, e, ctx, `SELECT nosuch FROM t`)
	qerr(t, e, ctx, `SELECT zzz.id FROM t WHERE zzz.id = 1`)
	qerr(t, e, ctx, `SELECT id FROM t WHERE nosuch = 1`)
	mustExec(t, e, `CREATE TABLE a (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `CREATE TABLE b (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `INSERT INTO a VALUES (1,7)`)
	mustExec(t, e, `INSERT INTO b VALUES (9,7)`)
	qerr(t, e, ctx, `SELECT id FROM a JOIN b ON a.x = b.x`)
	// Case-insensitive column names resolve.
	if rows := qrows(t, e, ctx, `SELECT ID FROM t WHERE ID = 1`); len(rows) != 1 {
		t.Errorf("SELECT ID: %v", rows)
	}
}

// P0-5 LEFT JOIN SELECT * keeps left columns; ordered duplicates
func TestP0_5_LeftJoinStar(t *testing.T) {
	e, ctx := p0Engine(t)
	mustExec(t, e, `CREATE TABLE a (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `CREATE TABLE b (id INT PRIMARY KEY, x INT)`)
	mustExec(t, e, `INSERT INTO a VALUES (1,7),(2,8)`)
	mustExec(t, e, `INSERT INTO b VALUES (9,7)`)
	rs, err := e.QueryOrdered(ctx, `SELECT * FROM a LEFT JOIN b ON a.x = b.x AND b.id = 999 ORDER BY a.id`)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.Columns) != 4 || len(rs.Values) != 2 {
		t.Fatalf("cols=%v vals=%v", rs.Columns, rs.Values)
	}
	if rs.Values[0][0] != int64(1) || rs.Values[0][1] != int64(7) || rs.Values[0][2] != nil {
		t.Errorf("left row destroyed: %v", rs.Values[0])
	}
}

// P0-6 projection expressions
func TestP0_6_Projections(t *testing.T) {
	e, ctx := p0Engine(t)
	rows := qrows(t, e, ctx, `SELECT id, age + 1 AS next_age, UPPER(name) AS u, CASE WHEN age >= 40 THEN 'old' ELSE 'young' END AS c FROM t WHERE id = 3`)
	if len(rows) != 1 || rows[0]["next_age"] != int64(41) || rows[0]["u"] != "CAROL" || rows[0]["c"] != "old" {
		t.Errorf("projections: %v", rows)
	}
	rs, err := e.QueryOrdered(ctx, `SELECT id, id FROM t WHERE id = 1`)
	if err != nil || len(rs.Columns) != 2 {
		t.Errorf("duplicate output columns: %+v %v", rs, err)
	}
}

// P0-7 constraints enforced on every write path
func TestP0_7_Constraints(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE parent (id INT PRIMARY KEY)`)
	mustExec(t, e, `INSERT INTO parent VALUES (1)`)
	mustExec(t, e, `CREATE TABLE u (id INT PRIMARY KEY, email TEXT UNIQUE, age INT CHECK (age >= 0), name TEXT NOT NULL, lvl INT DEFAULT 7, pid INT REFERENCES parent(id), code VARCHAR(3))`)
	mustExec(t, e, `INSERT INTO u (id,email,age,name,pid,code) VALUES (1,'a@x',30,'alice',1,'abc')`)
	if rows := qrows(t, e, ctx, `SELECT lvl FROM u WHERE id=1`); rows[0]["lvl"] != int64(7) {
		t.Errorf("DEFAULT not applied: %v", rows)
	}
	xerr(t, e, ctx, `INSERT INTO u (id,email,age,name) VALUES (2,'a@x',30,'bob')`)                // UNIQUE
	xerr(t, e, ctx, `INSERT INTO u (id,email,age,name) VALUES (2,'b@x',-5,'bob')`)                // CHECK
	xerr(t, e, ctx, `INSERT INTO u (id,email,age,name) VALUES (2,'b@x',30,NULL)`)                 // NOT NULL
	xerr(t, e, ctx, `INSERT INTO u (id,email,age,name,pid) VALUES (2,'b@x',30,'bob',99)`)         // FK
	xerr(t, e, ctx, `INSERT INTO u (id,email,age,name) VALUES (2,'b@x','five','bob')`)            // type
	xerr(t, e, ctx, `INSERT INTO u (id,email,age,name,code) VALUES (2,'b@x',30,'bob','toolong')`) // VARCHAR len
	xerr(t, e, ctx, `UPDATE u SET age = -1 WHERE id = 1`)                                         // CHECK on UPDATE
	xerr(t, e, ctx, `UPDATE u SET nosuch = 1 WHERE id = 1`)                                       // unknown SET col
	xerr(t, e, ctx, `DELETE FROM parent WHERE id = 1`)                                            // FK restrict
}

// P0-8 PK update identity
func TestP0_8_PKUpdate(t *testing.T) {
	e, ctx := p0Engine(t)
	mustExec(t, e, `CREATE INDEX idx_t_email ON t(email)`)
	mustExec(t, e, `UPDATE t SET id = 100 WHERE id = 1`)
	if rows := qrows(t, e, ctx, `SELECT name FROM t WHERE id = 100`); len(rows) != 1 || rows[0]["name"] != "alice" {
		t.Errorf("PK point lookup after PK update: %v", rows)
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE email = 'a@x' ORDER BY id`); len(rows) != 2 {
		t.Errorf("index after PK update: %v", rows)
	}
	xerr(t, e, ctx, `UPDATE t SET id = 3 WHERE id = 100`) // duplicate PK
}

// P0-9 index/scan parity for type-mismatched equality
func TestP0_9_IndexScanParity(t *testing.T) {
	e, ctx := p0Engine(t)
	mustExec(t, e, `CREATE INDEX idx_t_age ON t(age)`)
	mustExec(t, e, `CREATE INDEX idx_t_name ON t(name)`)
	for _, q := range []string{
		`SELECT id FROM t WHERE age = '30'`,
		`SELECT id FROM t WHERE age = '30' OR id = 999`,
	} {
		rows := qrows(t, e, ctx, q)
		// INTEGER affinity converts '30' -> 30 (SQLite): both paths agree.
		if len(rows) != 2 {
			t.Errorf("%q: %d rows, want 2 (index/scan parity)", q, len(rows))
		}
	}
	a := qrows(t, e, ctx, `SELECT id FROM t WHERE name = 5`)
	b := qrows(t, e, ctx, `SELECT id FROM t WHERE name = 5 OR id = 999`)
	if len(a) != len(b) {
		t.Errorf("name=5 parity: index %d vs scan %d", len(a), len(b))
	}
}

// P0-10 statement atomicity incl. inside Tx
func TestP0_10_Atomicity(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE u (id INT PRIMARY KEY, v INT)`)
	xerr(t, e, ctx, `INSERT INTO u VALUES (1,10),(1,11),(2,20)`)
	if rows := qrows(t, e, ctx, `SELECT id FROM u`); len(rows) != 0 {
		t.Errorf("partial insert survived: %v", rows)
	}
	tx, err := e.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO u VALUES (1,10),(1,11)`); err == nil {
		t.Fatal("expected duplicate PK error")
	}
	// Tx not poisoned: further statements work.
	if _, err := tx.Exec(ctx, `INSERT INTO u VALUES (3,30)`); err != nil {
		t.Fatalf("tx poisoned by failed statement: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM u`); len(rows) != 0 {
		t.Errorf("rollback left rows: %v", rows)
	}
}

// P0-11 LIMIT ? and subquery placeholders
func TestP0_11_Placeholders(t *testing.T) {
	e, ctx := p0Engine(t)
	rows := qrows(t, e, ctx, `SELECT id FROM t WHERE age > ? ORDER BY id LIMIT ?`, 0, 1)
	if len(rows) != 1 {
		t.Errorf("LIMIT ? binding: %d rows, want 1", len(rows))
	}
	rows = qrows(t, e, ctx, `SELECT id FROM t WHERE id IN (SELECT id FROM t WHERE age = ?)`, 30)
	if len(rows) != 2 {
		t.Errorf("IN subquery placeholder: %d rows, want 2", len(rows))
	}
	rows = qrows(t, e, ctx, `SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t t2 WHERE t2.id = ?) AND id = 1`, 3)
	if len(rows) != 1 {
		t.Errorf("EXISTS placeholder: %d rows, want 1", len(rows))
	}
	qerr(t, e, ctx, `SELECT id FROM t WHERE id = ?`, 1, 2) // extra arg
	qerr(t, e, ctx, `SELECT id FROM t WHERE id = ?`)       // missing arg
}

// P0-12 nonexistent table errors in all shapes
func TestP0_12_NoSuchTable(t *testing.T) {
	e, ctx := p0Engine(t)
	for _, q := range []string{
		`SELECT * FROM nosuchtable`,
		`SELECT * FROM nosuchtable ORDER BY id`,
		`SELECT id, COUNT(*) FROM nosuchtable GROUP BY id`,
		`SELECT * FROM nosuchtable LIMIT 1`,
		`SELECT * FROM t JOIN nosuchtable ON t.id = nosuchtable.id`,
	} {
		qerr(t, e, ctx, q)
	}
	xerr(t, e, ctx, `INSERT INTO nosuchtable VALUES (1)`)
	xerr(t, e, ctx, `UPDATE nosuchtable SET x = 1`)
	xerr(t, e, ctx, `DELETE FROM nosuchtable`)
}

// P0-14 int64 exactness + aggregate correctness
func TestP0_14_Int64AndAggregates(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE big (id INT PRIMARY KEY, v INT)`)
	mustExec(t, e, `INSERT INTO big VALUES (1, 9007199254740993)`)
	rows := qrows(t, e, ctx, `SELECT v FROM big WHERE id = 1`)
	if rows[0]["v"] != int64(9007199254740993) {
		t.Errorf("int64 round-trip: %#v", rows[0]["v"])
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM big WHERE v = 9007199254740992`); len(rows) != 0 {
		t.Errorf("9007199254740992 must not match 9007199254740993")
	}
	e2, ctx2 := p0Engine(t)
	rows = qrows(t, e2, ctx2, `SELECT SUM(age) AS s, MIN(name) AS mn, MAX(name) AS mx FROM t`)
	if rows[0]["s"] != int64(100) || rows[0]["mn"] != "alice" || rows[0]["mx"] != "erin" {
		t.Errorf("SUM/MIN/MAX: %v", rows[0])
	}
	rows = qrows(t, e2, ctx2, `SELECT SUM(age) AS s FROM t WHERE id = 999`)
	if rows[0]["s"] != nil {
		t.Errorf("SUM over empty set must be NULL, got %#v", rows[0]["s"])
	}
}

// P0-15 COUNT(DISTINCT), FILTER, GROUP BY key typing
func TestP0_15_DistinctFilterGroupKeys(t *testing.T) {
	e, ctx := p0Engine(t)
	rows := qrows(t, e, ctx, `SELECT COUNT(DISTINCT email) AS c, SUM(score) FILTER (WHERE score > 25) AS s FROM t`)
	if rows[0]["c"] != int64(4) || rows[0]["s"] != int64(120) {
		t.Errorf("COUNT DISTINCT/FILTER: %v", rows[0])
	}
	mustExec(t, e, `CREATE TABLE g (v TEXT)`)
	mustExec(t, e, `INSERT INTO g VALUES ('1'),(NULL),('<nil>')`)
	rows = qrows(t, e, ctx, `SELECT v, COUNT(*) AS c FROM g GROUP BY v`)
	if len(rows) != 3 {
		t.Errorf("GROUP BY NULL vs '<nil>' vs '1': %d groups, want 3: %v", len(rows), rows)
	}
	qerr(t, e, ctx, `SELECT name, COUNT(*) AS c FROM t GROUP BY email`) // bare column
}

// P0-16 UNION arity/dedup/order/limit
func TestP0_16_Union(t *testing.T) {
	e, ctx := p0Engine(t)
	if rows := qrows(t, e, ctx, `SELECT id AS x FROM t WHERE id <= 2 UNION SELECT id AS y FROM t WHERE id <= 2`); len(rows) != 2 {
		t.Errorf("UNION dedup by value not name: %d rows, want 2", len(rows))
	}
	qerr(t, e, ctx, `SELECT id FROM t UNION SELECT id, name FROM t`)
	rows := qrows(t, e, ctx, `SELECT id FROM t UNION SELECT id FROM t ORDER BY id DESC LIMIT 2`)
	if len(rows) != 2 || rows[0]["id"] != int64(5) {
		t.Errorf("UNION ORDER BY/LIMIT binds whole result: %v", rows)
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM t WHERE id <= 3 INTERSECT SELECT id FROM t WHERE id >= 2`); len(rows) != 2 {
		t.Errorf("INTERSECT: %d rows, want 2", len(rows))
	}
	if rows := qrows(t, e, ctx, `SELECT id FROM t EXCEPT SELECT id FROM t WHERE id <= 3`); len(rows) != 2 {
		t.Errorf("EXCEPT: %d rows, want 2", len(rows))
	}
}

// P0-17 auto-increment advance + LastInsertId
func TestP0_17_AutoIncrement(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE u (id INT PRIMARY KEY, v TEXT)`)
	mustExec(t, e, `INSERT INTO u (id, v) VALUES (1, 'a')`)
	mustExec(t, e, `INSERT INTO u (v) VALUES ('b')`)
	rows := qrows(t, e, ctx, `SELECT id FROM u WHERE v = 'b'`)
	if rows[0]["id"] != int64(2) {
		t.Errorf("auto-increment after explicit insert: %v, want 2", rows[0]["id"])
	}
	if id, ok := e.LastInsertID(); !ok || id != 2 {
		t.Errorf("LastInsertID = (%d,%v), want (2,true)", id, ok)
	}
}

// P0-18 ON CONFLICT / IGNORE / REPLACE / RETURNING / CTE
func TestP0_18_UpsertReturningCTE(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE u (id INT PRIMARY KEY, v INT)`)
	mustExec(t, e, `INSERT INTO u VALUES (1, 10)`)
	mustExec(t, e, `INSERT INTO u VALUES (1, 99) ON CONFLICT(id) DO NOTHING`)
	if rows := qrows(t, e, ctx, `SELECT v FROM u WHERE id=1`); rows[0]["v"] != int64(10) {
		t.Errorf("ON CONFLICT DO NOTHING: %v", rows)
	}
	mustExec(t, e, `INSERT INTO u VALUES (1, 20) ON CONFLICT(id) DO UPDATE SET v = excluded.v`)
	if rows := qrows(t, e, ctx, `SELECT v FROM u WHERE id=1`); rows[0]["v"] != int64(20) {
		t.Errorf("ON CONFLICT DO UPDATE: %v", rows)
	}
	mustExec(t, e, `INSERT IGNORE INTO u VALUES (1, 55)`)
	mustExec(t, e, `REPLACE INTO u VALUES (1, 33)`)
	if rows := qrows(t, e, ctx, `SELECT v FROM u WHERE id=1`); rows[0]["v"] != int64(33) {
		t.Errorf("REPLACE: %v", rows)
	}
	rs, err := e.QueryOrdered(ctx, `INSERT INTO u VALUES (2, 40) RETURNING id, v`)
	if err != nil || len(rs.Values) != 1 || rs.Values[0][0] != int64(2) {
		t.Errorf("INSERT RETURNING: %+v %v", rs, err)
	}
	rows := qrows(t, e, ctx, `WITH q AS (SELECT id FROM u WHERE v > 30) SELECT id FROM q`)
	if len(rows) != 2 {
		t.Errorf("CTE: %v", rows)
	}
	rows = qrows(t, e, ctx, `WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 5) SELECT x FROM cnt`)
	if len(rows) != 5 {
		t.Errorf("recursive CTE: %v", rows)
	}
}

// P0-19 PK identity typing
func TestP0_19_PKIdentity(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	mustExec(t, e, `CREATE TABLE u (id TEXT PRIMARY KEY, v INT)`)
	mustExec(t, e, `INSERT INTO u VALUES ('1', 10), ('a/b', 20)`)
	if rows := qrows(t, e, ctx, `SELECT v FROM u WHERE id = 'a/b'`); len(rows) != 1 || rows[0]["v"] != int64(20) {
		t.Errorf("PK with slash: %v", rows)
	}
	mustExec(t, e, `CREATE TABLE w (a INT, b TEXT, v INT, PRIMARY KEY (a, b))`)
	mustExec(t, e, `INSERT INTO w VALUES (1,'x',10),(1,'y',20)`)
	xerr(t, e, ctx, `INSERT INTO w VALUES (1,'x',99)`)
	if rows := qrows(t, e, ctx, `SELECT v FROM w WHERE a=1 AND b='y'`); len(rows) != 1 {
		t.Errorf("composite PK lookup: %v", rows)
	}
}

// P0-13 driver column order inside Tx + aggregates + SELECT *
func TestP0_13_DriverColumnOrder(t *testing.T) {
	e, ctx := p0Engine(t)
	db := e.OpenDB()
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT name, id FROM t WHERE id = 1`)
	if err != nil {
		t.Fatal(err)
	}
	cols, _ := rows.Columns()
	if fmt.Sprint(cols) != "[name id]" {
		t.Errorf("Tx column order: %v, want [name id]", cols)
	}
	rows.Close()
	rows2, err := db.QueryContext(ctx, `SELECT COUNT(*) AS c, MAX(age) AS m FROM t`)
	if err != nil {
		t.Fatal(err)
	}
	cols2, _ := rows2.Columns()
	if fmt.Sprint(cols2) != "[c m]" {
		t.Errorf("aggregate column order: %v", cols2)
	}
	rows2.Close()
	rows3, err := db.QueryContext(ctx, `SELECT * FROM t WHERE id = 1`)
	if err != nil {
		t.Fatal(err)
	}
	cols3, _ := rows3.Columns()
	if fmt.Sprint(cols3) != "[id name age email score]" {
		t.Errorf("SELECT * order must be schema order: %v", cols3)
	}
	rows3.Close()
}

// Unsupported constructs are loud, never silent.
func TestUnsupportedAreLoud(t *testing.T) {
	e, ctx := p0Engine(t)
	for _, q := range []string{
		`SELECT id FROM t WHERE name COLLATE nosuchcollation = 'alice'`,
		`SELECT nosuchfn(id) FROM t`,
		`GRANT SELECT ON t TO bob`,
	} {
		if _, err := e.Query(ctx, q); err == nil {
			if _, err2 := e.Exec(ctx, q); err2 == nil {
				t.Errorf("%q must error loudly", q)
			}
		}
	}
	if !strings.Contains(fmt.Sprint(qrows(t, e, ctx, `SELECT 1+2 AS x`)), "3") {
		t.Errorf("expression SELECT 1+2")
	}
}
