package main

import (
	"context"
	"io"
	"testing"
)

func TestOperationsE2E(t *testing.T) {
	bin, cleanup, err := buildPluginBin()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	sum, err := run(context.Background(), io.Discard, bin)
	if err != nil {
		t.Fatal(err)
	}
	if sum.WorkflowStatus != "completed" || sum.Compensated != "compensated" {
		t.Fatalf("statuses: %+v", sum)
	}
	if sum.SearchRows != 2 {
		t.Fatalf("vtab search rows=%d want 2", sum.SearchRows)
	}
	if sum.WebhookEvent != "order.completed" {
		t.Fatalf("webhook event %q", sum.WebhookEvent)
	}
}
