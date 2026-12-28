package sql

import (
	"context"
	"testing"
)

// Behavioral replacement for the old stmtUnqualifiable classification
// test: the v2.1 scope-based resolver must (a) resolve correlated
// outer references in every clause position, and (b) error loudly on
// unknown columns instead of silently treating them as NULL/outer.
func TestScopeResolution_CorrelatedAndUnknown(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(newMemKV())
	for _, q := range []string{
		`CREATE TABLE bench (id INT PRIMARY KEY, age INT, city TEXT, x INT)`,
		`CREATE TABLE other (x INT, age INT)`,
		`INSERT INTO bench VALUES (1, 30, 'ktm', 5), (2, 40, 'pkr', 7)`,
		`INSERT INTO other VALUES (5, 30), (9, 99)`,
	} {
		if _, err := e.Exec(ctx, q); err != nil {
			t.Fatalf("setup %q: %v", q, err)
		}
	}
	good := map[string]int{
		"inSubquery":     1,
		"existsSubquery": 1,
		"scalarSubquery": 1,
	}
	queries := map[string]string{
		"inSubquery":     "SELECT id FROM bench WHERE x IN (SELECT x FROM other)",
		"existsSubquery": "SELECT id FROM bench b WHERE EXISTS (SELECT 1 FROM other o WHERE o.x = b.x)",
		"scalarSubquery": "SELECT id FROM bench WHERE age = (SELECT MAX(age) FROM other WHERE other.x = bench.x)",
		"plain":          "SELECT id FROM bench WHERE age > 5",
		"union":          "SELECT id FROM bench UNION SELECT x FROM other",
	}
	for name, q := range queries {
		rows, err := e.Query(ctx, q)
		if err != nil {
			t.Errorf("%s: %q: %v", name, q, err)
			continue
		}
		if want, ok := good[name]; ok && len(rows) != want {
			t.Errorf("%s: got %d rows, want %d", name, len(rows), want)
		}
	}
	for _, q := range []string{
		"SELECT nope FROM bench",
		"SELECT id FROM bench WHERE nope > 1",
		"SELECT bench.nope FROM bench",
		"SELECT other.x FROM bench",
	} {
		if _, err := e.Query(ctx, q); err == nil {
			t.Errorf("%q must error (unknown column)", q)
		}
	}
}
