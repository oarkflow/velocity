package authjwt

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSecurity_APIKeyLifecycleAndRotationRevocation(t *testing.T) {
	p := New()
	k := newTestKernel(t, map[string]any{"secret": "0123456789abcdef0123456789abcdef"})
	if err := p.Init(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	id, key, err := p.CreateAPIKey(context.Background(), "svc", []string{"reader"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	principal, err := p.Authenticate(context.Background(), key)
	if err != nil || principal.Subject != "svc" {
		t.Fatalf("api key auth: %+v %v", principal, err)
	}
	if err := p.RevokeAPIKey(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authenticate(context.Background(), key); err == nil {
		t.Fatal("revoked api key still authenticates")
	}
	// Rotation: old token verifies during grace, new tokens use new secret.
	oldTok, err := p.Issue("alice", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RotateSecret(context.Background(), "fedcba9876543210fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authenticate(context.Background(), oldTok); err != nil {
		t.Fatalf("old token should verify during rotation grace: %v", err)
	}
}

func TestSecurity_SecretFileStableAcrossInstances(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "jwt.key")
	p1 := New()
	if err := p1.Init(context.Background(), newTestKernel(t, map[string]any{"secret_file": sf})); err != nil {
		t.Fatal(err)
	}
	tok, err := p1.Issue("alice", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p2 := New()
	if err := p2.Init(context.Background(), newTestKernel(t, map[string]any{"secret_file": sf})); err != nil {
		t.Fatal(err)
	}
	if _, err := p2.Authenticate(context.Background(), tok); err != nil {
		t.Fatalf("token from first instance must verify in second via secret_file: %v", err)
	}
}
