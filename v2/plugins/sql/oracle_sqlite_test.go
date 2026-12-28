package sql

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"testing"
)

// Oracle battery: identical SQL run against the sqlite3 CLI (reference
// semantics) and this engine; normalized outputs must match. Cases are
// chosen where SQLite-leaning semantics are promised; documented
// divergences (strict type enforcement, DECIMAL) are excluded.
func TestSQLiteOracleBattery(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not available")
	}
	setup := []string{
		`CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, age INT, email TEXT, score INT)`,
		`INSERT INTO t VALUES (1,'alice',30,'a@x',10),(2,'bob',NULL,'b@x',20),(3,'carol',40,'a@x',30),(4,'dan',NULL,'d@x',40),(5,'erin',30,'e@x',50)`,
		`CREATE TABLE a (id INTEGER PRIMARY KEY, x INT)`,
		`CREATE TABLE b (id INTEGER PRIMARY KEY, x INT)`,
		`INSERT INTO a VALUES (1,NULL),(2,7),(3,8)`,
		`INSERT INTO b VALUES (9,7),(10,11)`,
	}
	queries := []string{
		`SELECT id FROM t WHERE age = NULL`,
		`SELECT id FROM t WHERE NOT (age = 30) ORDER BY id`,
		`SELECT id FROM t WHERE age NOT IN (30, NULL)`,
		`SELECT id FROM t WHERE age IN (30, NULL) ORDER BY id`,
		`SELECT DISTINCT email FROM t ORDER BY email`,
		`SELECT email, COUNT(*) FROM t GROUP BY email HAVING COUNT(*) > 1`,
		`SELECT SUM(age), COUNT(age), COUNT(*), MIN(name), MAX(name) FROM t`,
		`SELECT SUM(age) FROM t WHERE id = 999`,
		`SELECT COUNT(DISTINCT email) FROM t`,
		`SELECT id, age + 1 FROM t WHERE id = 1`,
		`SELECT CASE WHEN age >= 40 THEN 'old' ELSE 'young' END FROM t WHERE id = 3`,
		`SELECT a.id, b.id FROM a JOIN b ON a.x = b.x`,
		`SELECT a.id, b.id FROM a LEFT JOIN b ON a.x = b.x ORDER BY a.id`,
		`SELECT id FROM t UNION SELECT id FROM a ORDER BY id`,
		`SELECT id FROM t WHERE id <= 3 INTERSECT SELECT id FROM t WHERE id >= 2 ORDER BY id`,
		`SELECT id FROM t EXCEPT SELECT id FROM t WHERE id <= 3 ORDER BY id`,
		`SELECT name FROM t ORDER BY age ASC, id ASC`,
		`SELECT name FROM t ORDER BY age DESC, id ASC`,
		`SELECT id, ROW_NUMBER() OVER (ORDER BY score DESC) FROM t ORDER BY id`,
		`SELECT min(3,1,2), max(3,1,2), min(1,NULL)`,
		`SELECT id FROM t WHERE name LIKE 'A%'`,
		`SELECT COALESCE(age, -1) FROM t ORDER BY id`,
		`SELECT id FROM t WHERE EXISTS (SELECT 1 FROM a WHERE a.x = t.score)`,
		`WITH q AS (SELECT id FROM t WHERE score > 25) SELECT id FROM q ORDER BY id`,
		`SELECT 9007199254740993`,
		`SELECT CAST('42' AS INTEGER) + 1`,
		`SELECT id FROM t WHERE age BETWEEN 30 AND 40 ORDER BY id`,
		`SELECT UPPER(name), LENGTH(name) FROM t WHERE id = 1`,
	}
	// sqlite side
	var script strings.Builder
	script.WriteString(".nullvalue NULL\n")
	for _, s := range setup {
		script.WriteString(s + ";\n")
	}
	for i, q := range queries {
		script.WriteString(fmt.Sprintf("SELECT 'CASE %d';\n%s;\n", i, q))
	}
	cmd := exec.Command("sqlite3", ":memory:", "-batch", "-noheader", "-list")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sqlite3 oracle: %v", err)
	}
	sqliteCases := map[int][]string{}
	cur := -1
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if strings.HasPrefix(line, "CASE ") {
			fmt.Sscanf(line, "CASE %d", &cur)
			continue
		}
		if cur >= 0 {
			sqliteCases[cur] = append(sqliteCases[cur], line)
		}
	}
	// engine side
	ctx := context.Background()
	e := NewEngine(newMemKV())
	for _, s := range setup {
		if _, err := e.Exec(ctx, s); err != nil {
			t.Fatalf("setup %q: %v", s, err)
		}
	}
	for i, q := range queries {
		rs, err := e.QueryOrdered(ctx, q)
		if err != nil {
			t.Errorf("case %d %q: engine error %v (sqlite: %v)", i, q, err, sqliteCases[i])
			continue
		}
		var got []string
		for _, vals := range rs.Values {
			parts := make([]string, len(vals))
			for j, v := range vals {
				parts[j] = oracleFormat(v)
			}
			got = append(got, strings.Join(parts, "|"))
		}
		want := sqliteCases[i]
		// Order-insensitive compare when query has no ORDER BY at top level
		// is overkill; all multi-row cases above are ordered or sorted here.
		if !strings.Contains(strings.ToUpper(q), "ORDER BY") {
			sort.Strings(got)
			sort.Strings(want)
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("case %d %q:\n engine: %v\n sqlite: %v", i, q, got, want)
		}
	}
}

func oracleFormat(v any) string {
	switch t := v.(type) {
	case nil:
		return "NULL"
	case bool:
		if t {
			return "1"
		}
		return "0"
	case float64:
		return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", t), "0"), ".")
	default:
		return fmt.Sprint(v)
	}
}
