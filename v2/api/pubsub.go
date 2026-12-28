package api

import (
	"context"
	"time"
)

// PubSubEvent is one revision-ordered log entry.
type PubSubEvent struct {
	Topic       string
	Tenant      string
	Revision    uint64
	Type        string
	Payload     map[string]any
	PublishedAt time.Time
}

// CDCChange is a change-data-capture record published via PubSubLogService.
type CDCChange struct {
	Entity string
	Op     string // insert|update|delete
	Key    string
	Before map[string]any
	After  map[string]any
}

// PubSubLogService is provided by plugins/pubsub as "pubsub-log" (the
// Redis-style fire-and-forget api.PubSubService keeps "pubsub"). Topics are
// tenant-scoped when Tenant is non-empty ("<tenant>/<topic>").
type PubSubLogService interface {
	Publish(ctx context.Context, tenant, topic, typ string, payload map[string]any) (*PubSubEvent, error)
	PublishCDC(ctx context.Context, tenant string, change CDCChange) (*PubSubEvent, error)
	// Poll returns events after the consumer's committed offset without
	// advancing it; Commit advances. Replay reads from an explicit revision.
	Poll(consumer, tenant, topic string, max int) ([]*PubSubEvent, error)
	Commit(consumer, tenant, topic string, revision uint64) error
	Replay(tenant, topic string, fromRevision uint64, max int) ([]*PubSubEvent, error)
	Offset(consumer, tenant, topic string) uint64
	LatestRevision(tenant, topic string) uint64
}
