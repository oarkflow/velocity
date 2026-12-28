package envelope

import (
	"bytes"
	"context"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionCreateNoOverwriteImportRollbackTenant(t *testing.T) {
	ctx := context.Background()
	p, _ := newPlugin(t)
	env, err := p.Create(ctx, "alice", api.Envelope{ID: "env1", Kind: "inline", Inline: []byte("v1")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.AppendCustodyEvent(ctx, "env1", "bob", "reviewed", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, "mallory", api.Envelope{ID: "env1", Kind: "inline", Inline: []byte("evil")}); err == nil {
		t.Fatal("Create overwrote existing envelope")
	}
	got, err := p.Get(ctx, "env1")
	if err != nil || string(got.Inline) != "v1" || len(got.Custody) != 2 {
		t.Fatalf("custody/content reset: %+v %v", got, err)
	}
	_ = env
	var buf bytes.Buffer
	if err := p.Export(ctx, "env1", &buf); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Import(ctx, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("Import overwrote existing envelope (rollback)")
	}
	if _, err := p.Import(ctx, bytes.NewReader(append(buf.Bytes(), 0x00))); err == nil {
		t.Fatal("Import trailing bytes accepted")
	}
	// Fresh instance import works; tenant isolation on Get.
	p2, _ := newPlugin(t)
	if _, err := p2.Import(ctx, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("fresh import: %v", err)
	}
	ctxB := api.WithTenant(ctx, "bob")
	if _, err := p.Get(ctxB, "env1"); err == nil {
		t.Fatal("tenant read global envelope")
	}
}
