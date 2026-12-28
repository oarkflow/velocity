package kv

import (
	"context"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	storagemem "github.com/oarkflow/velocity/v2/plugins/storage-mem"
)

func TestRegressionNamespaceIsolation(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	// Plant internal keys directly in backend.
	_ = p.storage.Put(ctx, api.Entry{Key: []byte("tenant/alice/secret"), Value: []byte("s")})
	_ = p.storage.Put(ctx, api.Entry{Key: []byte("b/bucket/o/k/latest"), Value: []byte("o")})
	for _, k := range []string{"tenant/alice/secret", "b/bucket/o/k/latest"} {
		if _, ok, _ := p.Get(ctx, k); ok {
			t.Fatalf("raw KV read internal key %s", k)
		}
		_ = p.Put(ctx, k, []byte("evil"))
		v, _, _ := p.storage.Get(ctx, []byte(k))
		if string(v) == "evil" {
			t.Fatalf("raw KV overwrote internal key %s", k)
		}
	}
}

func TestRegressionGetIntoEmptyIncrTTLOverflowNegativeTTL(t *testing.T) {
	ctx := context.Background()
	p := &Plugin{storage: storagemem.NewEngine()}
	_ = p.Put(ctx, "empty", []byte{})
	buf := []byte("stale-buffer")
	out, ok, err := p.GetInto(ctx, "empty", buf)
	if err != nil || !ok || len(out) != 0 {
		t.Fatalf("GetInto empty=%q ok=%v err=%v", out, ok, err)
	}
	if err := p.PutWithTTL(ctx, "k", []byte("v"), -time.Second); err == nil {
		t.Fatal("negative TTL accepted")
	}
	_ = p.PutWithTTL(ctx, "counter", []byte("41"), time.Hour)
	if n, err := p.Incr(ctx, "counter", 1); err != nil || n != 42 {
		t.Fatalf("Incr=%d %v", n, err)
	}
	if ttl, err := p.TTL(ctx, "counter"); err != nil || ttl <= 0 || ttl > time.Hour {
		t.Fatalf("TTL after Incr=%v %v", ttl, err)
	}
	_ = p.Put(ctx, "big", []byte(strconv.FormatInt(math.MaxInt64, 10)))
	if _, err := p.Incr(ctx, "big", 1); err == nil {
		t.Fatal("Incr overflow accepted")
	}
	if ttl, _ := p.TTL(ctx, "missing"); ttl != -2*time.Second {
		t.Fatalf("TTL missing=%v", ttl)
	}
	_ = p.Put(ctx, "plain", []byte("v"))
	if ttl, _ := p.TTL(ctx, "plain"); ttl != -1*time.Second {
		t.Fatalf("TTL plain=%v", ttl)
	}
}
