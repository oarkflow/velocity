package lock

import (
	"context"
	"testing"
	"time"
)

func TestSecurity_StaleHolderCannotReleaseOrRenew(t *testing.T) {
	p := newTestPlugin(t)
	ctx := context.Background()
	h1, err := p.Acquire(ctx, "res-stale", 60*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(90 * time.Millisecond)
	h2, err := p.Acquire(ctx, "res-stale", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := h1.Release(ctx); err == nil {
		t.Fatal("stale holder released new holder's lock")
	}
	if err := h1.Renew(ctx, time.Minute); err == nil {
		t.Fatal("stale holder renewed new holder's lock")
	}
	f1, _ := h1.(interface{ FencingToken() int64 })
	f2, _ := h2.(interface{ FencingToken() int64 })
	if f1 == nil || f2 == nil || f2.FencingToken() <= f1.FencingToken() {
		t.Fatal("fencing token must increase across holders")
	}
	if err := h2.Release(ctx); err != nil {
		t.Fatal(err)
	}
}
