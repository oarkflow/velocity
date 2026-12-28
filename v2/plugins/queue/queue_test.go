package queue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/plugins/operation"
)

func TestQueueLeaseDLQPriorityFairnessPersistence(t *testing.T) {
	ctx := context.Background()
	kv := operation.NewMemKV()
	s := NewService(WithKV(kv))
	// Priority within tenant; fairness across tenants.
	_, _ = s.Enqueue(ctx, "jobs", map[string]any{"n": "a-low"}, EnqueueOpts("a", 1))
	_, _ = s.Enqueue(ctx, "jobs", map[string]any{"n": "a-high"}, EnqueueOpts("a", 9))
	_, _ = s.Enqueue(ctx, "jobs", map[string]any{"n": "b-one"}, EnqueueOpts("b", 1))
	m1, err := s.Dequeue(ctx, "jobs", time.Minute)
	if err != nil || m1.Payload["n"] != "a-high" {
		t.Fatalf("priority: %+v %v", m1, err)
	}
	m2, _ := s.Dequeue(ctx, "jobs", time.Minute)
	if m2.Payload["n"] != "b-one" {
		t.Fatalf("fairness: got %v want b-one", m2.Payload["n"])
	}
	if err := s.Ack(ctx, m1.ID, "wrong-token"); err == nil {
		t.Fatal("ack with stale token accepted")
	}
	if err := s.Ack(ctx, m1.ID, m1.LeaseToken); err != nil {
		t.Fatal(err)
	}

	// Visibility timeout: leased message invisible, then reappears.
	s2 := NewService()
	now := time.Now()
	s2.now = func() time.Time { return now }
	_, _ = s2.Enqueue(ctx, "q", map[string]any{"n": 1}, EnqueueOpts("", 0))
	leased, _ := s2.Dequeue(ctx, "q", time.Second)
	if _, err := s2.Dequeue(ctx, "q", time.Second); !errors.Is(err, errEmpty()) {
		t.Fatalf("leased message visible: %v", err)
	}
	now = now.Add(2 * time.Second)
	again, err := s2.Dequeue(ctx, "q", time.Second)
	if err != nil || again.ID != leased.ID || again.Attempts != 2 {
		t.Fatalf("visibility redelivery: %+v %v", again, err)
	}
	// Nack until DLQ (maxAttempts default 3; attempts already 2).
	_ = s2.Nack(ctx, again.ID, again.LeaseToken, "fail", 0)
	third, _ := s2.Dequeue(ctx, "q", time.Second)
	_ = s2.Nack(ctx, third.ID, third.LeaseToken, "fail again", 0)
	if dlq := s2.DeadLetters("q"); len(dlq) != 1 || dlq[0].LastError != "fail again" {
		t.Fatalf("dlq: %+v", dlq)
	}

	// Persistence: fresh service over same KV reloads pending messages.
	s3 := NewService(WithKV(kv))
	if err := s3.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if s3.Depth("jobs") != 2 {
		t.Fatalf("reload depth=%d want 2", s3.Depth("jobs"))
	}
}
