package backup

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	storagemem "github.com/oarkflow/velocity/v2/plugins/storage-mem"
)

func TestRegressionEncryptedTTLAtomicScope(t *testing.T) {
	ctx := context.Background()
	src := storagemem.NewEngine()
	_ = src.Put(ctx, api.Entry{Key: []byte("keep/a"), Value: []byte("plaintext-secret"), TTL: time.Hour})
	_ = src.Put(ctx, api.Entry{Key: []byte("other/b"), Value: []byte("x")})
	p := &Plugin{storage: src, hmacKey: []byte("test-hmac-key-0123456789")}
	var buf bytes.Buffer
	if err := p.Export(ctx, &buf, "keep/"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "plaintext-secret") {
		t.Fatal("backup contains plaintext")
	}

	dst := storagemem.NewEngine()
	_ = dst.Put(ctx, api.Entry{Key: []byte("keep/stale"), Value: []byte("old")})
	p2 := &Plugin{storage: dst, hmacKey: []byte("test-hmac-key-0123456789")}
	// Tampered restore leaves DB untouched.
	tampered := append([]byte(nil), buf.Bytes()...)
	tampered[len(tampered)-1] ^= 0xFF
	if err := p2.Restore(ctx, bytes.NewReader(tampered)); err == nil {
		t.Fatal("tampered restore accepted")
	}
	if v, ok, _ := dst.Get(ctx, []byte("keep/stale")); !ok || string(v) != "old" {
		t.Fatal("failed restore mutated DB")
	}
	// Good restore: scoped replace + TTL preserved.
	if err := p2.Restore(ctx, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := dst.Get(ctx, []byte("keep/stale")); ok {
		t.Fatal("stale scoped key survived restore")
	}
	_, ok, expiry, err := dst.GetWithExpiry(ctx, []byte("keep/a"))
	if err != nil || !ok || expiry == 0 {
		t.Fatalf("TTL not preserved ok=%v expiry=%d err=%v", ok, expiry, err)
	}
	// Tenant cannot import global-scope stream.
	ctxB := api.WithTenant(ctx, "bob")
	if err := p2.Import(ctxB, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("tenant imported global backup")
	}
	// Trailing bytes rejected.
	if err := p2.Import(ctx, bytes.NewReader(append(buf.Bytes(), 0x00))); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}
