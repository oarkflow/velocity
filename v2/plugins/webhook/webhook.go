// Package webhook implements the signed webhooks plugin ("webhook"):
// HMAC-SHA256 signing, timestamp replay window, inbound delivery-id
// dedup, delivery log with retries, and an SSRF guard that blocks
// private/loopback/link-local targets (checked at dial time against
// the resolved IP, so DNS rebinding to a private address is refused)
// unless a subscription explicitly sets AllowPrivate.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Sign returns the X-Velocity-Signature header value for body:
// "t=<unix>,v1=<hex hmac-sha256(secret, t + '.' + body)>".
func Sign(secret string, ts time.Time, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts.Unix())
	mac.Write(body)
	return fmt.Sprintf("t=%d,v1=%s", ts.Unix(), hex.EncodeToString(mac.Sum(nil)))
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// GuardedDialer returns a DialContext that resolves host, refuses
// private IPs (unless allowPrivate), and dials the validated IP
// directly — the checked address is the dialed address.
func GuardedDialer(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			if !allowPrivate && isPrivateIP(ip) {
				return nil, fmt.Errorf("%w: %s resolves to private %s", api.ErrWebhookSSRF, host, ip)
			}
			conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("webhook: no addresses for %s", host)
		}
		return nil, lastErr
	}
}

func validateTarget(rawURL string, allowPrivate bool) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: invalid URL %q", api.ErrWebhookSSRF, rawURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: scheme %q not allowed", api.ErrWebhookSSRF, u.Scheme)
	}
	if !allowPrivate {
		if ip := net.ParseIP(u.Hostname()); ip != nil && isPrivateIP(ip) {
			return fmt.Errorf("%w: %s is a private address", api.ErrWebhookSSRF, u.Hostname())
		}
	}
	return nil
}

type Service struct {
	mu           sync.Mutex
	subs         map[string]*api.WebhookSubscription
	deliveries   []*api.WebhookDelivery
	seenInbound  map[string]bool
	kv           api.KVService
	reg          api.OperationRegistry
	now          func() time.Time
	maxAttempts  int
	backoff      time.Duration
	replayWindow time.Duration
	clientFor    func(allowPrivate bool, host string) *http.Client
}

type Option func(*Service)

func WithKV(kv api.KVService) Option              { return func(s *Service) { s.kv = kv } }
func WithRegistry(r api.OperationRegistry) Option { return func(s *Service) { s.reg = r } }
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}
func WithMaxAttempts(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.maxAttempts = n
		}
	}
}
func WithBackoff(d time.Duration) Option      { return func(s *Service) { s.backoff = d } }
func WithReplayWindow(d time.Duration) Option { return func(s *Service) { s.replayWindow = d } }

func NewService(opts ...Option) *Service {
	s := &Service{subs: map[string]*api.WebhookSubscription{}, seenInbound: map[string]bool{},
		now: time.Now, maxAttempts: 3, backoff: 200 * time.Millisecond, replayWindow: 5 * time.Minute}
	s.clientFor = func(allowPrivate bool, host string) *http.Client {
		tr := &http.Transport{
			DialContext:     GuardedDialer(allowPrivate),
			TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		return &http.Client{Timeout: 10 * time.Second, Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// Redirects must pass the same SSRF validation.
				return validateTarget(req.URL.String(), allowPrivate)
			}}
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

func newID() string { var b [8]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }

func (s *Service) Subscribe(sub api.WebhookSubscription) (*api.WebhookSubscription, error) {
	if sub.Secret == "" {
		return nil, fmt.Errorf("webhook: subscription secret required")
	}
	if err := validateTarget(sub.URL, sub.AllowPrivate); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sub.ID == "" {
		sub.ID = newID()
	}
	sub.Enabled = true
	cp := sub
	s.subs[sub.ID] = &cp
	if s.kv != nil {
		if raw, err := json.Marshal(cp); err == nil {
			_ = s.kv.Put(context.Background(), "webhook/sub/"+cp.ID, raw)
		}
	}
	out := cp
	return &out, nil
}

func (s *Service) Unsubscribe(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.subs[id]; !ok {
		return fmt.Errorf("webhook: subscription %q not found", id)
	}
	delete(s.subs, id)
	if s.kv != nil {
		_ = s.kv.Delete(context.Background(), "webhook/sub/"+id)
	}
	return nil
}

func (s *Service) Load(ctx context.Context) error {
	if s.kv == nil {
		return nil
	}
	items, _, err := s.kv.Scan(ctx, "webhook/sub/", 100000, "")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, raw := range items {
		var sub api.WebhookSubscription
		if json.Unmarshal(raw, &sub) == nil && sub.ID != "" {
			cp := sub
			s.subs[sub.ID] = &cp
		}
	}
	return nil
}

func (s *Service) Publish(ctx context.Context, tenant, event string, payload map[string]any) ([]*api.WebhookDelivery, error) {
	s.mu.Lock()
	var targets []*api.WebhookSubscription
	for _, sub := range s.subs {
		if !sub.Enabled || (sub.Tenant != "" && sub.Tenant != tenant) {
			continue
		}
		if len(sub.Events) > 0 {
			match := false
			for _, e := range sub.Events {
				if e == event || e == "*" {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		cp := *sub
		targets = append(targets, &cp)
	}
	s.mu.Unlock()
	var out []*api.WebhookDelivery
	for _, sub := range targets {
		d := s.deliver(ctx, sub, event, payload)
		s.mu.Lock()
		s.deliveries = append(s.deliveries, d)
		s.mu.Unlock()
		if s.kv != nil {
			if raw, err := json.Marshal(d); err == nil {
				_ = s.kv.Put(ctx, "webhook/delivery/"+d.ID, raw)
			}
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *Service) deliver(ctx context.Context, sub *api.WebhookSubscription, event string, payload map[string]any) *api.WebhookDelivery {
	d := &api.WebhookDelivery{ID: newID(), SubscriptionID: sub.ID, Event: event,
		Payload: payload, Status: "failed", At: s.now()}
	body, _ := json.Marshal(map[string]any{"id": d.ID, "event": event, "payload": payload})
	u, _ := url.Parse(sub.URL)
	client := s.clientFor(sub.AllowPrivate, u.Hostname())
	var lastErr error
	for attempt := 1; attempt <= s.maxAttempts; attempt++ {
		d.Attempts = attempt
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.URL, bytes.NewReader(body))
		if err != nil {
			lastErr = err
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Velocity-Event", event)
		req.Header.Set("X-Velocity-Delivery", d.ID)
		req.Header.Set("X-Velocity-Signature", Sign(sub.Secret, s.now(), body))
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			d.HTTPStatus = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				d.Status = "delivered"
				d.Error = ""
				return d
			}
			lastErr = fmt.Errorf("webhook: endpoint returned %d", resp.StatusCode)
		}
		if attempt < s.maxAttempts && s.backoff > 0 {
			select {
			case <-ctx.Done():
				lastErr = ctx.Err()
			case <-time.After(s.backoff << (attempt - 1)):
			}
		}
	}
	if lastErr != nil {
		d.Error = lastErr.Error()
	}
	return d
}

func (s *Service) Deliveries() []*api.WebhookDelivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*api.WebhookDelivery, len(s.deliveries))
	for i, d := range s.deliveries {
		cp := *d
		out[i] = &cp
	}
	return out
}

// VerifyInbound checks signature, timestamp freshness. Replay dedup by
// delivery id happens in InboundHandler (needs the id header).
func (s *Service) VerifyInbound(secret, header string, body []byte) error {
	var tsStr, sig string
	for _, part := range strings.Split(header, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			tsStr = kv[1]
		case "v1":
			sig = kv[1]
		}
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || sig == "" {
		return fmt.Errorf("%w: malformed signature header", api.ErrWebhookSignature)
	}
	age := s.now().Sub(time.Unix(ts, 0))
	if age > s.replayWindow || age < -s.replayWindow {
		return fmt.Errorf("%w: timestamp outside %s window", api.ErrWebhookSignature, s.replayWindow)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(want), []byte(sig)) != 1 {
		return fmt.Errorf("%w: HMAC mismatch", api.ErrWebhookSignature)
	}
	return nil
}

func (s *Service) InboundHandler(secret, operation string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		if err := s.VerifyInbound(secret, r.Header.Get("X-Velocity-Signature"), body); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		deliveryID := r.Header.Get("X-Velocity-Delivery")
		if deliveryID != "" {
			s.mu.Lock()
			seen := s.seenInbound[deliveryID]
			s.seenInbound[deliveryID] = true
			s.mu.Unlock()
			if seen {
				http.Error(w, api.ErrWebhookReplay.Error(), http.StatusConflict)
				return
			}
		}
		if operation != "" {
			if s.reg == nil {
				http.Error(w, "webhook: no operation registry wired", http.StatusInternalServerError)
				return
			}
			var payload map[string]any
			_ = json.Unmarshal(body, &payload)
			if _, err := s.reg.Dispatch(r.Context(), api.OperationCall{Name: operation,
				Source: "webhook", Input: map[string]any{
					"event": r.Header.Get("X-Velocity-Event"), "payload": payload}}); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
}

var _ api.WebhookService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "webhook"

type Plugin struct {
	svc *Service
	kv  api.KVService
	reg api.OperationRegistry
}

type PluginOption func(*Plugin)

func WithPluginKV(kv api.KVService) PluginOption { return func(p *Plugin) { p.kv = kv } }
func WithPluginRegistry(r api.OperationRegistry) PluginOption {
	return func(p *Plugin) { p.reg = r }
}
func New(opts ...PluginOption) *Plugin {
	p := &Plugin{}
	for _, o := range opts {
		o(p)
	}
	return p
}
func (p *Plugin) Name() string                   { return pluginName }
func (p *Plugin) Version() string                { return "2.1.0" }
func (p *Plugin) Dependencies() []string         { return nil }
func (p *Plugin) OptionalDependencies() []string { return []string{"kv", "operation"} }
func (p *Plugin) ConfigSchema() map[string]any {
	return map[string]any{"max_attempts": "int", "replay_window_seconds": "int"}
}
func (p *Plugin) Capabilities() []string { return []string{"webhook.deliver", "webhook.receive"} }
func (p *Plugin) Service() *Service {
	if p.svc == nil {
		p.svc = NewService(WithKV(p.kv), WithRegistry(p.reg))
	}
	return p.svc
}
func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	if p.kv == nil {
		if svc, ok := k.Registry().Lookup("kv"); ok {
			if kv, ok := svc.(api.KVService); ok {
				p.kv = kv
			}
		}
	}
	if p.reg == nil {
		if svc, ok := k.Registry().Lookup("operation"); ok {
			if reg, ok := svc.(api.OperationRegistry); ok {
				p.reg = reg
			}
		}
	}
	svc := p.Service()
	if p.kv != nil && svc.kv == nil {
		svc.kv = p.kv
	}
	if p.reg != nil && svc.reg == nil {
		svc.reg = p.reg
	}
	if n := k.Config().Scoped(pluginName).Int("max_attempts", 0); n > 0 {
		svc.maxAttempts = n
	}
	if err := svc.Load(ctx); err != nil {
		return err
	}
	return k.Registry().Provide("webhook", api.WebhookService(svc))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error  { return nil }
func (p *Plugin) Health() api.Health          { return api.Health{Status: "ok"} }

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
