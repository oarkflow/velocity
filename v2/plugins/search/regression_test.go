package search

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// tenantKV scopes keys by tenant like the real KV plugin.
type tenantKV struct{ inner *memKV }

func (t *tenantKV) pfx(ctx context.Context) string {
	if tenant, ok := api.TenantFromContext(ctx); ok && tenant != "" {
		return "tenant/" + tenant + "/kv/"
	}
	return "kv/"
}
func (t *tenantKV) Put(ctx context.Context, k string, v []byte) error {
	return t.inner.Put(ctx, t.pfx(ctx)+k, v)
}
func (t *tenantKV) PutWithTTL(ctx context.Context, k string, v []byte, ttl time.Duration) error {
	return t.inner.Put(ctx, t.pfx(ctx)+k, v)
}
func (t *tenantKV) Get(ctx context.Context, k string) ([]byte, bool, error) {
	return t.inner.Get(ctx, t.pfx(ctx)+k)
}
func (t *tenantKV) Delete(ctx context.Context, k string) error {
	return t.inner.Delete(ctx, t.pfx(ctx)+k)
}
func (t *tenantKV) Exists(ctx context.Context, k string) (bool, error) {
	return t.inner.Exists(ctx, t.pfx(ctx)+k)
}
func (t *tenantKV) Incr(ctx context.Context, k string, d int64) (int64, error) { return 0, nil }
func (t *tenantKV) Keys(ctx context.Context, pattern string) ([]string, error) {
	return t.inner.Keys(ctx, pattern)
}
func (t *tenantKV) Scan(ctx context.Context, prefix string, limit int, cursor string) (map[string][]byte, string, error) {
	items, next, err := t.inner.Scan(ctx, t.pfx(ctx)+prefix, limit, cursor)
	out := make(map[string][]byte, len(items))
	for k, v := range items {
		out[strings.TrimPrefix(k, t.pfx(ctx))] = v
	}
	if next != "" {
		next = strings.TrimPrefix(next, t.pfx(ctx))
	}
	return out, next, err
}
func (t *tenantKV) Batch(ctx context.Context, ops []api.KVBatchOp) error {
	for _, op := range ops {
		if op.Delete {
			if err := t.Delete(ctx, op.Key); err != nil {
				return err
			}
		} else if err := t.Put(ctx, op.Key, op.Value); err != nil {
			return err
		}
	}
	return nil
}

func TestRegressionTenantIsolationFullTextAndVector(t *testing.T) {
	ctx := context.Background()
	kv := &tenantKV{inner: newMemKV()}
	ft := newFullTextIndex(kv, true)
	ctxA := api.WithTenant(ctx, "alice")
	ctxB := api.WithTenant(ctx, "bob")
	if err := ft.Index(ctxA, "doc1", map[string]any{"body": "secretalpha report"}); err != nil {
		t.Fatal(err)
	}
	if hits, err := ft.Query(ctxB, "secretalpha", 10); err != nil || len(hits) != 0 {
		t.Fatalf("tenant B fulltext leak: %v %v", hits, err)
	}
	if hits, err := ft.Query(ctxA, "secretalpha", 10); err != nil || len(hits) != 1 {
		t.Fatalf("tenant A fulltext: %v %v", hits, err)
	}
	vec := newVectorIndex(kv, hnswConfig{Dimension: 4, M: 8, EfConstruction: 64, EfSearch: 32})
	if err := vec.Upsert(ctxA, "v1", []float32{1, 0, 0, 0}, nil); err != nil {
		t.Fatal(err)
	}
	if hits, err := vec.Search(ctxB, []float32{1, 0, 0, 0}, 5); err != nil || len(hits) != 0 {
		t.Fatalf("tenant B vector leak: %v %v", hits, err)
	}
	if hits, err := vec.Search(ctxA, []float32{1, 0, 0, 0}, 5); err != nil || len(hits) != 1 {
		t.Fatalf("tenant A vector: %v %v", hits, err)
	}
}

func TestRegressionORAndBM25(t *testing.T) {
	ctx := context.Background()
	ft := newFullTextIndex(newMemKV(), true)
	_ = ft.Index(ctx, "d1", map[string]any{"body": "apple banana"})
	_ = ft.Index(ctx, "d2", map[string]any{"body": "cherry date"})
	_ = ft.Index(ctx, "d3", map[string]any{"body": "elderberry fig"})
	hits, err := ft.Query(ctx, "apple OR cherry", 10)
	if err != nil || len(hits) != 2 {
		t.Fatalf("OR hits=%v err=%v", hits, err)
	}
	// BM25: rare term in short doc beats common term repeated in long doc
	// for a two-term query where raw TF would rank the long doc first.
	ft2 := newFullTextIndex(newMemKV(), true)
	_ = ft2.Index(ctx, "short", map[string]any{"body": "zebra common"})
	long := "common common common common common common common common zebra " + strings.Repeat("filler ", 50)
	_ = ft2.Index(ctx, "long", map[string]any{"body": long})
	for i := 0; i < 20; i++ {
		_ = ft2.Index(ctx, fmt.Sprintf("f%d", i), map[string]any{"body": "common filler text here"})
	}
	hits, err = ft2.Query(ctx, "zebra common", 10)
	if err != nil || len(hits) == 0 || hits[0].Key != "short" {
		t.Fatalf("BM25 ranking=%v err=%v, want short first", hits, err)
	}
}

func TestRegressionVectorRestartAndValidation(t *testing.T) {
	ctx := context.Background()
	kv := newMemKV()
	cfg := hnswConfig{Dimension: 8, M: 8, EfConstruction: 64, EfSearch: 64}
	idx := newVectorIndex(kv, cfg)
	for i := 0; i < 100; i++ {
		v := make([]float32, 8)
		v[i%8] = 1
		v[(i+1)%8] = float32(i%5) / 10
		if err := idx.Upsert(ctx, fmt.Sprintf("v%d", i), v, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Restart: fresh index over same KV must recall k hits (persisted adjacency).
	idx2 := newVectorIndex(kv, cfg)
	hits, err := idx2.Search(ctx, []float32{1, 0, 0, 0, 0, 0, 0, 0}, 10)
	if err != nil || len(hits) != 10 {
		t.Fatalf("restart search hits=%d err=%v", len(hits), err)
	}
	if _, err := idx2.Search(ctx, []float32{1, 0, 0, 0, 0, 0, 0, 0}, -1); err == nil {
		t.Fatal("k<0 accepted")
	}
	if err := idx2.Upsert(ctx, "nan", []float32{float32(math.NaN()), 0, 0, 0, 0, 0, 0, 0}, nil); err == nil {
		t.Fatal("NaN vector accepted")
	}
	if err := idx2.Upsert(ctx, "zero", make([]float32, 8), nil); err == nil {
		t.Fatal("zero vector accepted")
	}
}
