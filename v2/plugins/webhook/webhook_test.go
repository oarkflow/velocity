package webhook

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestWebhookSignVerifyDeliverSSRFReplay(t *testing.T) {
	ctx := context.Background()
	var gotSig, gotEvent string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Velocity-Signature")
		gotEvent = r.Header.Get("X-Velocity-Event")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	s := NewService(WithBackoff(time.Millisecond))
	// SSRF: loopback target refused without AllowPrivate.
	if _, err := s.Subscribe(api.WebhookSubscription{URL: srv.URL, Secret: "s3cret"}); !errors.Is(err, api.ErrWebhookSSRF) {
		t.Fatalf("loopback subscription accepted: %v", err)
	}
	if _, err := s.Subscribe(api.WebhookSubscription{URL: "file:///etc/passwd", Secret: "x", AllowPrivate: true}); !errors.Is(err, api.ErrWebhookSSRF) {
		t.Fatalf("file scheme accepted: %v", err)
	}
	if _, err := s.Subscribe(api.WebhookSubscription{URL: srv.URL, Secret: "s3cret",
		Events: []string{"order.created"}, AllowPrivate: true}); err != nil {
		t.Fatal(err)
	}

	deliveries, err := s.Publish(ctx, "", "order.created", map[string]any{"id": 7})
	if err != nil || len(deliveries) != 1 || deliveries[0].Status != "delivered" {
		t.Fatalf("publish: %+v %v", deliveries, err)
	}
	if gotEvent != "order.created" {
		t.Fatalf("event header %q", gotEvent)
	}
	if err := s.VerifyInbound("s3cret", gotSig, gotBody); err != nil {
		t.Fatalf("delivered signature does not verify: %v", err)
	}
	if err := s.VerifyInbound("wrong", gotSig, gotBody); !errors.Is(err, api.ErrWebhookSignature) {
		t.Fatalf("wrong secret verified: %v", err)
	}
	stale := Sign("s3cret", time.Now().Add(-time.Hour), gotBody)
	if err := s.VerifyInbound("s3cret", stale, gotBody); !errors.Is(err, api.ErrWebhookSignature) {
		t.Fatalf("stale timestamp verified: %v", err)
	}
	// Non-matching event: no delivery.
	d2, _ := s.Publish(ctx, "", "order.deleted", map[string]any{})
	if len(d2) != 0 {
		t.Fatalf("filtered event delivered: %+v", d2)
	}
	if len(s.Deliveries()) != 1 {
		t.Fatal("delivery log wrong")
	}

	// Inbound replay dedup.
	handler := s.InboundHandler("in-secret", "")
	body := []byte(`{"event":"ping"}`)
	req := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/hook", bytesReader(body))
		r.Header.Set("X-Velocity-Signature", Sign("in-secret", time.Now(), body))
		r.Header.Set("X-Velocity-Delivery", "delivery-1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec
	}
	if rec := req(); rec.Code != 200 {
		t.Fatalf("inbound: %d", rec.Code)
	}
	if rec := req(); rec.Code != http.StatusConflict {
		t.Fatalf("replay: %d want 409", rec.Code)
	}
}

type sliceReader struct {
	b []byte
	i int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
func bytesReader(b []byte) io.Reader { return &sliceReader{b: b} }
