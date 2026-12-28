package redisdata

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionZSetTieNaNTypeTTL(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	for _, m := range []string{"c", "aa", "b"} {
		if err := p.ZAdd(ctx, "z", 1, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	members, err := p.ZRange(ctx, "z", 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{string(members[0]), string(members[1]), string(members[2])}
	if got[0] != "aa" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("tie order=%v want [aa b c]", got)
	}
	if err := p.ZAdd(ctx, "z", math.NaN(), []byte("x")); err == nil {
		t.Fatal("NaN score accepted")
	}
	// WRONGTYPE
	if _, err := p.LPush(ctx, "z", []byte("v")); !errors.Is(err, api.ErrWrongType) {
		t.Fatalf("LPush on zset err=%v want WRONGTYPE", err)
	}
	if typ, _ := p.Type(ctx, "z"); typ != "zset" {
		t.Fatalf("Type=%q", typ)
	}
	if ok, err := p.Expire(ctx, "z", 30*time.Millisecond); err != nil || !ok {
		t.Fatalf("Expire=%v %v", ok, err)
	}
	if ttl, _ := p.TTL(ctx, "z"); ttl <= 0 || ttl > 30*time.Millisecond {
		t.Fatalf("TTL=%v", ttl)
	}
	time.Sleep(50 * time.Millisecond)
	if typ, _ := p.Type(ctx, "z"); typ != "none" {
		t.Fatalf("expired Type=%q", typ)
	}
	if ttl, _ := p.TTL(ctx, "z"); ttl != -2*time.Second {
		t.Fatalf("expired TTL=%v", ttl)
	}
}

func TestRegressionAtomicSetSlashKeysEmptyPushTenantPubSubRace(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	var wg sync.WaitGroup
	var total int64
	var mu sync.Mutex
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, _ := p.SAdd(ctx, "s", []byte("m"))
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	if total != 1 {
		t.Fatalf("concurrent SAdd total=%d want 1", total)
	}
	// Slash ambiguity: hash key a/b field c vs key a field b/c
	_ = p.HSet(ctx, "a/b", "c", []byte("1"))
	_ = p.HSet(ctx, "a", "b/c", []byte("2"))
	if v, ok, _ := p.HGet(ctx, "a/b", "c"); !ok || string(v) != "1" {
		t.Fatalf("hash slash1=%q %v", v, ok)
	}
	if v, ok, _ := p.HGet(ctx, "a", "b/c"); !ok || string(v) != "2" {
		t.Fatalf("hash slash2=%q %v", v, ok)
	}
	if _, err := p.LPush(ctx, "l"); err == nil {
		t.Fatal("empty LPUSH accepted")
	}
	ctxA := api.WithTenant(ctx, "alice")
	_, _ = p.SAdd(ctxA, "s", []byte("secret"))
	if ok, _ := p.SIsMember(ctx, "s", []byte("secret")); ok {
		t.Fatal("tenant set leak")
	}
	// PubSub publish/unsubscribe race loop
	for i := 0; i < 200; i++ {
		_, unsub, err := p.Subscribe(ctx, "chan")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _, _ = p.Publish(ctx, "chan", []byte("hi")); close(done) }()
		unsub()
		<-done
	}
}
