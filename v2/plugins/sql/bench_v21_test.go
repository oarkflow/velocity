package sql

import (
	"context"
	"fmt"
	"testing"
)

// SQL-layer benchmarks over in-memory KV (isolates engine cost from
// storage). Parallel variant proves no global parse serialization.
func seedBenchTable(b *testing.B, e *Engine, n int) {
	b.Helper()
	ctx := context.Background()
	if _, err := e.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name TEXT, age INT)`); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := e.Exec(ctx, fmt.Sprintf(`INSERT INTO bench VALUES (%d, 'user-%d', %d)`, i, i, i%100)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEngineSelectByPK(b *testing.B) {
	e := NewEngine(newMemKV())
	seedBenchTable(b, e, 10000)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Query(ctx, `SELECT * FROM bench WHERE id = ?`, (i*7919)%10000); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEngineSelectByPKParallel(b *testing.B) {
	e := NewEngine(newMemKV())
	seedBenchTable(b, e, 10000)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			if _, err := e.Query(ctx, `SELECT * FROM bench WHERE id = ?`, (i*7919)%10000); err != nil {
				b.Fatal(err)
			}
			i++
		}
	})
}

func BenchmarkEngineInsert(b *testing.B) {
	e := NewEngine(newMemKV())
	ctx := context.Background()
	if _, err := e.Exec(ctx, `CREATE TABLE bench (id INT PRIMARY KEY, name TEXT, age INT)`); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Exec(ctx, `INSERT INTO bench VALUES (?, ?, ?)`, i, fmt.Sprintf("user-%d", i), i%100); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEngineUpdateByPK(b *testing.B) {
	e := NewEngine(newMemKV())
	seedBenchTable(b, e, 10000)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Exec(ctx, `UPDATE bench SET age = age + 1 WHERE id = ?`, i%10000); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEngineSelectLimitPushdown(b *testing.B) {
	e := NewEngine(newMemKV())
	seedBenchTable(b, e, 10000)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := e.Query(ctx, `SELECT * FROM bench WHERE age > 50 LIMIT 10`)
		if err != nil || len(rows) != 10 {
			b.Fatalf("rows=%d err=%v", len(rows), err)
		}
	}
}
