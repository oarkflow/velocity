package mem

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionValidationEvictionExpiryClose(t *testing.T) {
	ctx := context.Background()
	e := NewEngine(WithMaxKeys(3))
	if err := e.Put(ctx, api.Entry{Key: []byte("k"), TTL: -time.Second}); err == nil {
		t.Fatal("negative TTL accepted")
	}
	for i := 0; i < 5; i++ {
		_ = e.Put(ctx, api.Entry{Key: []byte(fmt.Sprintf("k%d", i)), Value: []byte("v")})
	}
	it, _ := e.Scan(ctx, nil)
	n := 0
	for it.Next() {
		n++
	}
	it.Close()
	if n != 3 {
		t.Fatalf("eviction: %d keys, want 3", n)
	}
	_ = e.Put(ctx, api.Entry{Key: []byte("ttl"), Value: []byte("v"), TTL: 20 * time.Millisecond})
	time.Sleep(40 * time.Millisecond)
	if _, ok, _ := e.Get(ctx, []byte("ttl")); ok {
		t.Fatal("expired key readable")
	}
	_ = e.Close()
	if err := e.Put(ctx, api.Entry{Key: []byte("x"), Value: []byte("v")}); err == nil {
		t.Fatal("write after close accepted")
	}
}

func TestRegressionScanPagination(t *testing.T) {
	ctx := context.Background()
	e := NewEngine()
	for i := 0; i < 100; i++ {
		_ = e.Put(ctx, api.Entry{Key: []byte(fmt.Sprintf("key%03d", i)), Value: []byte("v")})
	}
	it, err := e.ScanFrom(ctx, nil, []byte("key050"), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer it.Close()
	var got []string
	for it.Next() {
		got = append(got, string(it.Key()))
	}
	if len(got) != 10 || got[0] != "key050" || got[9] != "key059" {
		t.Fatalf("page=%v", got)
	}
}
