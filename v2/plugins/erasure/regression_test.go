package erasure

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionEmptyCorruptMetaDeleteTenantHealDiscovery(t *testing.T) {
	ctx := context.Background()
	p, mb := newTestPlugin(t)
	if err := p.StoreShards(ctx, "empty", []byte{}); err != nil {
		t.Fatal(err)
	}
	got, err := p.ReadShards(ctx, "empty")
	if err != nil || len(got) != 0 {
		t.Fatalf("empty round trip=%q %v", got, err)
	}
	// Corrupt meta: short hashes must error, not panic.
	bad, _ := json.Marshal(shardMeta{OriginalSize: 10, DataShards: 4, ParityShards: 2, ShardHashes: []string{"abcd"}})
	mb.mu.Lock()
	mb.data[string(metaKey(ctx, "bad"))] = bad
	mb.mu.Unlock()
	if _, err := p.ReadShards(ctx, "bad"); err == nil {
		t.Fatal("corrupt meta accepted")
	}
	// Delete removes all keys.
	_ = p.StoreShards(ctx, "gone", []byte("some data to shard and delete"))
	if err := p.DeleteShards(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	it, _ := mb.Scan(ctx, []byte("erasure/gone/"))
	n := 0
	for it.Next() {
		n++
	}
	it.Close()
	if n != 0 {
		t.Fatalf("%d shard keys leaked", n)
	}
	// Tenant isolation.
	ctxA := api.WithTenant(ctx, "alice")
	_ = p.StoreShards(ctxA, "shared-id", []byte("alice data"))
	if _, err := p.ReadShards(ctx, "shared-id"); err == nil {
		t.Fatal("global read tenant shards")
	}
	got, err = p.ReadShards(ctxA, "shared-id")
	if err != nil || !bytes.Equal(got, []byte("alice data")) {
		t.Fatalf("tenant read=%q %v", got, err)
	}
	// Healing discovery after restart: fresh plugin, corrupt shard, scan heals.
	data := []byte("heal me after restart please, heal me after restart")
	_ = p.StoreShards(ctx, "healme", data)
	corrupt(t, mb, shardKey(ctx, "healme", 0))
	p2, _ := newTestPlugin(t)
	p2.storage = mb
	p2.scanAndHealAll(ctx)
	got, err = p2.ReadShards(ctx, "healme")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("heal after restart=%q %v", got, err)
	}
	if ok, corruptIdx, _ := p2.VerifyShards(ctx, "healme"); !ok || len(corruptIdx) != 0 {
		t.Fatalf("still corrupt after heal: %v %v", ok, corruptIdx)
	}
}
