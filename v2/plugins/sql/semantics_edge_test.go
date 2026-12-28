package sql

import (
	"context"
	"testing"
)

func TestSemanticsEdges(t *testing.T) {
	e, ctx := p0Engine(t)
	// Scalar subquery: SQLite takes first row; multiple columns error.
	rows := qrows(t, e, ctx, `SELECT (SELECT name FROM t ORDER BY id) AS n`)
	if rows[0]["n"] != "alice" {
		t.Errorf("scalar subquery first row: %v", rows)
	}
	qerr(t, e, ctx, `SELECT (SELECT id, name FROM t) AS n`)
	// Scalar min/max multi-arg.
	rows = qrows(t, e, ctx, `SELECT min(3, 1, 2) AS a, max(3, 1, 2) AS b, min(1, NULL) AS c`)
	if rows[0]["a"] != int64(1) || rows[0]["b"] != int64(3) || rows[0]["c"] != nil {
		t.Errorf("scalar min/max: %v", rows[0])
	}
	// Empty IN list is false (SQLite: x IN () -> 0).
	rows = qrows(t, e, ctx, `SELECT id FROM t WHERE id IN ()`)
	if len(rows) != 0 {
		t.Errorf("IN (): %v", rows)
	}
	// ON CONFLICT target must match PK/unique.
	ctx2 := context.Background()
	e2 := NewEngine(newMemKV())
	mustExec(t, e2, `CREATE TABLE u (id INT PRIMARY KEY, v INT)`)
	mustExec(t, e2, `INSERT INTO u VALUES (1, 10)`)
	xerr(t, e2, ctx2, `INSERT INTO u VALUES (1, 20) ON CONFLICT(v) DO NOTHING`)
	// CTE shadowing a real table, then real table visible again after.
	mustExec(t, e2, `CREATE TABLE q (id INT PRIMARY KEY)`)
	mustExec(t, e2, `INSERT INTO q VALUES (42)`)
	rows = qrows(t, e2, ctx2, `WITH q AS (SELECT 1 AS id) SELECT id FROM q`)
	if rows[0]["id"] != int64(1) {
		t.Errorf("CTE shadow: %v", rows)
	}
	rows = qrows(t, e2, ctx2, `SELECT id FROM q`)
	if rows[0]["id"] != int64(42) {
		t.Errorf("CTE restore: %v", rows)
	}
	// ORDER BY NULL placement: NULLs first ASC (SQLite), last DESC.
	rows = qrows(t, e, ctx, `SELECT age FROM t ORDER BY age ASC, id ASC`)
	if rows[0]["age"] != nil {
		t.Errorf("NULLs first ASC: %v", rows)
	}
	rows = qrows(t, e, ctx, `SELECT age FROM t ORDER BY age DESC, id ASC`)
	if rows[len(rows)-1]["age"] != nil {
		t.Errorf("NULLs last DESC: %v", rows)
	}
	// LIKE escape + case-insensitive ASCII.
	mustExec(t, e2, `CREATE TABLE lk (id INT PRIMARY KEY, s TEXT)`)
	mustExec(t, e2, `INSERT INTO lk VALUES (1,'100%'),(2,'100x'),(3,'Apple')`)
	if rows := qrows(t, e2, ctx2, `SELECT id FROM lk WHERE s LIKE '100\%' ESCAPE '\'`); len(rows) != 1 {
		t.Errorf("LIKE ESCAPE: %v", rows)
	}
	if rows := qrows(t, e2, ctx2, `SELECT id FROM lk WHERE s LIKE 'apple'`); len(rows) != 1 {
		t.Errorf("LIKE case-insensitive: %v", rows)
	}
	if rows := qrows(t, e2, ctx2, `SELECT id FROM lk WHERE s NOT LIKE 'a%'`); len(rows) != 2 {
		t.Errorf("NOT LIKE: %v", rows)
	}
}
