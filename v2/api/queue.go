package api

import (
	"context"
	"errors"
	"time"
)

var ErrQueueEmpty = errors.New("queue: no message available")

// QueueMessage is one durable queue entry.
type QueueMessage struct {
	ID             string
	Queue          string
	Tenant         string
	Operation      string // operation to dispatch, if worker-driven
	Payload        map[string]any
	Priority       int // higher dequeues first (within tenant fairness)
	Attempts       int
	MaxAttempts    int
	VisibleAt      time.Time
	LeaseUntil     time.Time
	LeaseToken     string
	EnqueuedAt     time.Time
	LastError      string
	DeadLetter     bool
	IdempotencyKey string
}

// QueueEnqueueOptions configures one enqueue.
type QueueEnqueueOptions struct {
	Tenant         string
	Operation      string
	Priority       int
	MaxAttempts    int
	Delay          time.Duration
	IdempotencyKey string
}

// QueueService is provided by plugins/queue as "queue".
type QueueService interface {
	Enqueue(ctx context.Context, queue string, payload map[string]any, opts QueueEnqueueOptions) (*QueueMessage, error)
	// Dequeue leases the next visible message for visibilityTimeout.
	// Selection is priority-ordered with per-tenant round-robin fairness.
	Dequeue(ctx context.Context, queue string, visibilityTimeout time.Duration) (*QueueMessage, error)
	Ack(ctx context.Context, id, leaseToken string) error
	// Nack requeues after delay, or dead-letters when attempts are spent.
	Nack(ctx context.Context, id, leaseToken, reason string, delay time.Duration) error
	DeadLetters(queue string) []*QueueMessage
	Depth(queue string) int
}
