package api

import (
	"context"
	"errors"
	"net/http"
	"time"
)

var (
	ErrWebhookSignature = errors.New("webhook: invalid signature or stale timestamp")
	ErrWebhookReplay    = errors.New("webhook: replayed delivery")
	ErrWebhookSSRF      = errors.New("webhook: target blocked by SSRF guard")
)

// WebhookSubscription is one outbound endpoint.
type WebhookSubscription struct {
	ID     string
	Tenant string
	URL    string
	Secret string
	Events []string // empty = all
	// AllowPrivate explicitly permits loopback/private targets (tests,
	// on-prem). Default false: SSRF guard blocks them.
	AllowPrivate bool
	Enabled      bool
}

// WebhookDelivery is one entry in the delivery log.
type WebhookDelivery struct {
	ID             string
	SubscriptionID string
	Event          string
	Payload        map[string]any
	Status         string // delivered|failed
	Attempts       int
	HTTPStatus     int
	Error          string
	At             time.Time
}

// WebhookService is provided by plugins/webhook as "webhook".
type WebhookService interface {
	Subscribe(sub WebhookSubscription) (*WebhookSubscription, error)
	Unsubscribe(id string) error
	// Publish delivers event to matching subscriptions (signed, retried,
	// logged) and returns the delivery records.
	Publish(ctx context.Context, tenant, event string, payload map[string]any) ([]*WebhookDelivery, error)
	Deliveries() []*WebhookDelivery
	// VerifyInbound checks HMAC signature + timestamp window + replay.
	VerifyInbound(secret string, header string, body []byte) error
	// InboundHandler verifies then dispatches operation (if non-empty).
	InboundHandler(secret, operation string) http.Handler
}
