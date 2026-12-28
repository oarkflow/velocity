package benchmarks

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
)

func BenchmarkSQLInsert(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	if _, err := eng.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name VARCHAR(255), age INT)`); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q := fmt.Sprintf(`INSERT INTO bench (id, name, age) VALUES (%d, 'user-%d', %d)`, i, i, i%100)
		if _, err := eng.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSQLSelectByPK(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	if _, err := eng.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name VARCHAR(255), age INT)`); err != nil {
		b.Fatal(err)
	}
	const n = 10000
	for i := 0; i < n; i++ {
		q := fmt.Sprintf(`INSERT INTO bench (id, name, age) VALUES (%d, 'user-%d', %d)`, i, i, i%100)
		if _, err := eng.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
	r := rand.New(rand.NewSource(1))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := r.Intn(n)
		q := fmt.Sprintf(`SELECT * FROM bench WHERE id = %d`, id)
		if _, err := eng.Query(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSQLSelectWhereScan(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	if _, err := eng.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name VARCHAR(255), age INT)`); err != nil {
		b.Fatal(err)
	}
	const n = 10000
	for i := 0; i < n; i++ {
		q := fmt.Sprintf(`INSERT INTO bench (id, name, age) VALUES (%d, 'user-%d', %d)`, i, i, i%100)
		if _, err := eng.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Query(ctx, `SELECT * FROM bench WHERE age > 50`); err != nil {
			b.Fatal(err)
		}
	}
}

// ---- v2.1 benchmarks: parallelism, prepared, declared indexes ----

func seedBench(b *testing.B, eng interface {
	Exec(context.Context, string, ...any) (int64, error)
}, n int) {
	b.Helper()
	ctx := context.Background()
	if _, err := eng.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name VARCHAR(255), age INT)`); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < n; i++ {
		q := fmt.Sprintf(`INSERT INTO bench (id, name, age) VALUES (%d, 'user-%d', %d)`, i, i, i%100)
		if _, err := eng.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
}

// Parallel point queries: proves statements no longer serialize on a
// global parse mutex (per-statement parser checkout + shared read lock).
func BenchmarkSQLSelectByPKParallel(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	seedBench(b, eng, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			id := (i * 7919) % 10000
			i++
			if _, err := eng.Query(ctx, `SELECT * FROM bench WHERE id = ?`, id); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSQLSelectByPKPrepared(b *testing.B) {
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

func BenchmarkSQLSelectDeclaredIndex(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	seedBench(b, eng, 10000)
	if _, err := eng.Exec(ctx, `CREATE INDEX idx_bench_age ON bench(age)`); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Query(ctx, `SELECT * FROM bench WHERE age = ?`, i%100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSQLSelectLimitPushdown(b *testing.B) {
	eng, cleanup := bootSQL(b)
	defer cleanup()
	ctx := context.Background()
	seedBench(b, eng, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := eng.Query(ctx, `SELECT * FROM bench WHERE age > 50 LIMIT 10`); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSQLUpdateByPK(b *testing.B) {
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
