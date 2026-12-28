package pubsub

import (
	"context"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/plugins/operation"
)

func TestPubSubOffsetsReplayTenantIsolationCDC(t *testing.T) {
	ctx := context.Background()
	kv := operation.NewMemKV()
	s := NewService(WithKV(kv))
	for i := 1; i <= 3; i++ {
		ev, err := s.Publish(ctx, "acme", "orders", "created", map[string]any{"n": i})
		if err != nil || ev.Revision != uint64(i) {
			t.Fatalf("publish %d: %+v %v", i, ev, err)
		}
	}
	_, _ = s.Publish(ctx, "other", "orders", "created", map[string]any{"n": 99})
	events, _ := s.Poll("billing", "acme", "orders", 2)
	if len(events) != 2 || events[0].Revision != 1 {
		t.Fatalf("poll: %+v", events)
	}
	// Poll does not advance; commit does.
	events, _ = s.Poll("billing", "acme", "orders", 10)
	if len(events) != 3 {
		t.Fatalf("poll advanced offset: %d events", len(events))
	}
	if err := s.Commit("billing", "acme", "orders", 2); err != nil {
		t.Fatal(err)
	}
	events, _ = s.Poll("billing", "acme", "orders", 10)
	if len(events) != 1 || events[0].Revision != 3 {
		t.Fatalf("after commit: %+v", events)
	}
	if err := s.Commit("billing", "acme", "orders", 1); err == nil {
		t.Fatal("offset regression accepted")
	}
	// Replay from scratch is independent of consumer offset.
	replay, _ := s.Replay("acme", "orders", 0, 10)
	if len(replay) != 3 {
		t.Fatalf("replay: %d", len(replay))
	}
	// Tenant isolation.
	if s.LatestRevision("other", "orders") != 1 || s.LatestRevision("acme", "orders") != 3 {
		t.Fatal("tenant topics leaked")
	}
	// CDC.
	ev, err := s.PublishCDC(ctx, "acme", api.CDCChange{Entity: "users", Op: "update", Key: "u1",
		Before: map[string]any{"name": "a"}, After: map[string]any{"name": "b"}})
	if err != nil || ev.Topic != "cdc.users" || ev.Type != "cdc.update" {
		t.Fatalf("cdc: %+v %v", ev, err)
	}
	if _, err := s.PublishCDC(ctx, "acme", api.CDCChange{Entity: "users", Op: "merge", Key: "u1"}); err == nil {
		t.Fatal("bad CDC op accepted")
	}
	// Persistence reload.
	s2 := NewService(WithKV(kv))
	if err := s2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if s2.LatestRevision("acme", "orders") != 3 || s2.Offset("billing", "acme", "orders") != 2 {
		t.Fatal("reload lost log/offset")
	}
}
