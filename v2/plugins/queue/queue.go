// Package queue implements the durable job queue plugin ("queue"):
// visibility-timeout leases, DLQ, priorities, per-tenant fairness.
// State is authoritative in memory and written through to KV (queue/)
// when one is wired; loaded back on Init.
package queue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

type Service struct {
	mu         sync.Mutex
	msgs       map[string]*api.QueueMessage
	kv         api.KVService
	now        func() time.Time
	lastTenant map[string]string // queue -> last tenant served (fairness)
	defaultMax int
}

type Option func(*Service)

func WithKV(kv api.KVService) Option { return func(s *Service) { s.kv = kv } }
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}
func WithDefaultMaxAttempts(n int) Option { return func(s *Service) { s.defaultMax = n } }

func NewService(opts ...Option) *Service {
	s := &Service{msgs: map[string]*api.QueueMessage{}, now: time.Now,
		lastTenant: map[string]string{}, defaultMax: 3}
	for _, o := range opts {
		o(s)
	}
	return s
}

func newID() string { var b [8]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }

func (s *Service) persist(ctx context.Context, m *api.QueueMessage) {
	if s.kv == nil {
		return
	}
	if raw, err := json.Marshal(m); err == nil {
		_ = s.kv.Put(ctx, "queue/msg/"+m.ID, raw)
	}
}
func (s *Service) unpersist(ctx context.Context, id string) {
	if s.kv != nil {
		_ = s.kv.Delete(ctx, "queue/msg/"+id)
	}
}

// Load restores persisted messages from KV.
func (s *Service) Load(ctx context.Context) error {
	if s.kv == nil {
		return nil
	}
	items, _, err := s.kv.Scan(ctx, "queue/msg/", 100000, "")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, raw := range items {
		var m api.QueueMessage
		if json.Unmarshal(raw, &m) == nil && m.ID != "" {
			mm := m
			s.msgs[m.ID] = &mm
		}
	}
	return nil
}

func (s *Service) Enqueue(ctx context.Context, queue string, payload map[string]any, opts api.QueueEnqueueOptions) (*api.QueueMessage, error) {
	if queue == "" {
		return nil, fmt.Errorf("queue: queue name required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if opts.IdempotencyKey != "" {
		for _, m := range s.msgs {
			if m.Queue == queue && m.IdempotencyKey == opts.IdempotencyKey && !m.DeadLetter {
				cp := *m
				return &cp, nil
			}
		}
	}
	max := opts.MaxAttempts
	if max < 1 {
		max = s.defaultMax
	}
	now := s.now()
	m := &api.QueueMessage{ID: newID(), Queue: queue, Tenant: opts.Tenant,
		Operation: opts.Operation, Payload: payload, Priority: opts.Priority,
		MaxAttempts: max, VisibleAt: now.Add(opts.Delay), EnqueuedAt: now,
		IdempotencyKey: opts.IdempotencyKey}
	s.msgs[m.ID] = m
	s.persist(ctx, m)
	cp := *m
	return &cp, nil
}

func (s *Service) Dequeue(ctx context.Context, queue string, visibility time.Duration) (*api.QueueMessage, error) {
	if visibility <= 0 {
		visibility = 30 * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var ready []*api.QueueMessage
	tenants := map[string]bool{}
	for _, m := range s.msgs {
		if m.Queue != queue || m.DeadLetter {
			continue
		}
		if m.VisibleAt.After(now) || m.LeaseUntil.After(now) {
			continue
		}
		ready = append(ready, m)
		tenants[m.Tenant] = true
	}
	if len(ready) == 0 {
		return nil, api.ErrQueueEmpty
	}
	// Fairness: rotate tenants; serve a tenant other than the last one
	// when more than one tenant has ready work.
	preferred := ""
	if len(tenants) > 1 {
		var ts []string
		for t := range tenants {
			ts = append(ts, t)
		}
		sort.Strings(ts)
		last := s.lastTenant[queue]
		for _, t := range ts {
			if t > last {
				preferred = t
				break
			}
		}
		if preferred == "" {
			preferred = ts[0]
		}
	}
	sort.Slice(ready, func(i, j int) bool {
		if preferred != "" {
			pi, pj := ready[i].Tenant == preferred, ready[j].Tenant == preferred
			if pi != pj {
				return pi
			}
		}
		if ready[i].Priority != ready[j].Priority {
			return ready[i].Priority > ready[j].Priority
		}
		return ready[i].EnqueuedAt.Before(ready[j].EnqueuedAt)
	})
	m := ready[0]
	m.Attempts++
	m.LeaseToken = newID()
	m.LeaseUntil = now.Add(visibility)
	s.lastTenant[queue] = m.Tenant
	s.persist(ctx, m)
	cp := *m
	return &cp, nil
}

func (s *Service) leased(id, token string) (*api.QueueMessage, error) {
	m, ok := s.msgs[id]
	if !ok {
		return nil, fmt.Errorf("queue: message %q not found", id)
	}
	if token == "" || m.LeaseToken != token {
		return nil, fmt.Errorf("queue: stale or missing lease token for %q", id)
	}
	return m, nil
}

func (s *Service) Ack(ctx context.Context, id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.leased(id, token); err != nil {
		return err
	}
	delete(s.msgs, id)
	s.unpersist(ctx, id)
	return nil
}

func (s *Service) Nack(ctx context.Context, id, token, reason string, delay time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.leased(id, token)
	if err != nil {
		return err
	}
	m.LastError = reason
	m.LeaseToken = ""
	m.LeaseUntil = time.Time{}
	if m.Attempts >= m.MaxAttempts {
		m.DeadLetter = true
	} else {
		m.VisibleAt = s.now().Add(delay)
	}
	s.persist(ctx, m)
	return nil
}

func (s *Service) DeadLetters(queue string) []*api.QueueMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*api.QueueMessage
	for _, m := range s.msgs {
		if m.Queue == queue && m.DeadLetter {
			cp := *m
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EnqueuedAt.Before(out[j].EnqueuedAt) })
	return out
}

func (s *Service) Depth(queue string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, m := range s.msgs {
		if m.Queue == queue && !m.DeadLetter {
			n++
		}
	}
	return n
}

// RunWorker dequeues and handles messages until ctx ends or the queue
// stays empty for idleRounds polls. Handler errors Nack (→ DLQ when
// attempts are spent); success Acks.
func (s *Service) RunWorker(ctx context.Context, queue string, visibility time.Duration,
	handler func(context.Context, api.QueueMessage) error) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg, err := s.Dequeue(ctx, queue, visibility)
		if err == api.ErrQueueEmpty {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if err != nil {
			return err
		}
		if herr := handler(ctx, *msg); herr != nil {
			_ = s.Nack(ctx, msg.ID, msg.LeaseToken, herr.Error(), 0)
		} else {
			_ = s.Ack(ctx, msg.ID, msg.LeaseToken)
		}
	}
}

var _ api.QueueService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "queue"

type Plugin struct {
	svc *Service
	kv  api.KVService
}

type PluginOption func(*Plugin)

func WithPluginKV(kv api.KVService) PluginOption { return func(p *Plugin) { p.kv = kv } }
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
func (p *Plugin) OptionalDependencies() []string { return []string{"kv"} }
func (p *Plugin) ConfigSchema() map[string]any {
	return map[string]any{"default_max_attempts": "int"}
}
func (p *Plugin) Capabilities() []string { return []string{"queue.enqueue", "queue.dequeue"} }
func (p *Plugin) Service() *Service {
	if p.svc == nil {
		p.svc = NewService(WithKV(p.kv))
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
	svc := p.Service()
	if p.kv != nil && svc.kv == nil {
		svc.kv = p.kv
	}
	if n := k.Config().Scoped(pluginName).Int("default_max_attempts", 0); n > 0 {
		svc.defaultMax = n
	}
	if err := svc.Load(ctx); err != nil {
		return err
	}
	return k.Registry().Provide("queue", api.QueueService(svc))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error  { return nil }
func (p *Plugin) Health() api.Health          { return api.Health{Status: "ok"} }

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
