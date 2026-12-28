package secret

import (
	"context"
	"strings"
	"testing"
)

func TestSecurity_DeleteExactNotPrefix(t *testing.T) {
	p, _ := newSecretPlugin(t)
	ctx := context.Background()
	if _, err := p.Set(ctx, "a", []byte("va")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Set(ctx, "a/v/x", []byte("vx")); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	got, err := p.Get(ctx, "a/v/x", 0)
	if err != nil || string(got) != "vx" {
		t.Fatalf("Delete(a) must not delete a/v/x: got %q err %v", got, err)
	}
}

func TestSecurity_NoPlaintextChecksumStored(t *testing.T) {
	p, k := newSecretPlugin(t)
	_ = k
	ctx := context.Background()
	if _, err := p.Set(ctx, "k1", []byte("topsecret-value")); err != nil {
		t.Fatal(err)
	}
	// Inspect backend through a fresh Get of the raw record via plugin storage.
	raw, ok, err := p.storage.Get(ctx, versionKey("k1", 1))
	if err != nil || !ok {
		t.Fatalf("raw record: ok=%v err=%v", ok, err)
	}
	if strings.Contains(string(raw), `"checksum":"`) && !strings.Contains(string(raw), `"checksum":""`) {
		t.Fatalf("plaintext checksum stored: %s", raw)
	}
	if strings.Contains(string(raw), "topsecret-value") {
		t.Fatal("plaintext secret stored")
	}
}
