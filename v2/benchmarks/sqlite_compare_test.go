package benchmarks

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// SQL-vs-SQLite comparison (see SQLITE_COMPARISON.md for methodology and
// recorded numbers). Matched as closely as possible:
//   - same schema/data (10k rows), same queries, prepared statements both
//   - SQLite: WAL + synchronous=NORMAL (durable-ish, not fsync-per-commit)
//   - Velocity: LSM-backed KV via the kernel boot path (its durability
//     is the storage plugin's; not identical to SQLite WAL — see doc)
// Losing rows are expected and reported, not hidden.

func openSQLite(b *testing.B) *sql.DB {
	b.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(b.TempDir(), "bench.db")+"?_journal_mode=WAL&_synchronous=NORMAL")
	if err != nil {
		b.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE bench (id INTEGER PRIMARY KEY, name TEXT, age INT)`); err != nil {
		b.Fatal(err)
	}
	return db
}

func seedSQLite(b *testing.B, db *sql.DB, n int) {
	b.Helper()
	tx, err := db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO bench (id, name, age) VALUES (?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := stmt.Exec(i, fmt.Sprintf("user-%d", i), i%100); err != nil {
			b.Fatal(err)
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkCompareInsertVelocity(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	if _, err := eng.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name VARCHAR(255), age INT)`); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Exec(ctx, `INSERT INTO bench (id, name, age) VALUES (?, ?, ?)`, i, fmt.Sprintf("user-%d", i), i%100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompareInsertSQLite(b *testing.B) {
	db := openSQLite(b)
	defer db.Close()
	stmt, err := db.Prepare(`INSERT INTO bench (id, name, age) VALUES (?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stmt.Exec(i, fmt.Sprintf("user-%d", i), i%100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompareSelectByPKVelocity(b *testing.B) {
	eng, cleanup := bootSQLEngine(b)
	defer cleanup()
	ctx := context.Background()
	seedBench(b, eng, 10000)
	prep, err := eng.Prepare(ctx, `SELECT * FROM bench WHERE id = ?`)
	if err != nil {
		b.Fatal(err)
	}
	defer prep.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := prep.Query(ctx, (i*7919)%10000); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompareSelectByPKSQLite(b *testing.B) {
	db := openSQLite(b)
	defer db.Close()
	seedSQLite(b, db, 10000)
	stmt, err := db.Prepare(`SELECT * FROM bench WHERE id = ?`)
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := stmt.Query((i * 7919) % 10000)
		if err != nil {
			b.Fatal(err)
		}
		for rows.Next() {
			var id, age int
			var name string
			if err := rows.Scan(&id, &name, &age); err != nil {
				b.Fatal(err)
			}
		}
		rows.Close()
	}
}

func BenchmarkCompareSelectWhereVelocity(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	seedBench(b, eng, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Query(ctx, `SELECT * FROM bench WHERE age > 50`); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompareSelectWhereSQLite(b *testing.B) {
	db := openSQLite(b)
	defer db.Close()
	seedSQLite(b, db, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := db.Query(`SELECT * FROM bench WHERE age > 50`)
		if err != nil {
			b.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var id, age int
			var name string
			if err := rows.Scan(&id, &name, &age); err != nil {
				b.Fatal(err)
			}
			n++
		}
		rows.Close()
		if n == 0 {
			b.Fatal("no rows")
		}
	}
}

func BenchmarkCompareUpdateByPKVelocity(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	seedBench(b, eng, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Exec(ctx, `UPDATE bench SET age = age + 1 WHERE id = ?`, i%10000); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompareUpdateByPKSQLite(b *testing.B) {
	db := openSQLite(b)
	defer db.Close()
	seedSQLite(b, db, 10000)
	stmt, err := db.Prepare(`UPDATE bench SET age = age + 1 WHERE id = ?`)
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stmt.Exec(i % 10000); err != nil {
			b.Fatal(err)
		}
	}
}
