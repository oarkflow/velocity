// Package pubsub implements the durable pub/sub + CDC plugin
// ("pubsub-log"): a revision-ordered append log per tenant topic with
// consumer offsets, replay, and CDC publishing. Persisted to KV
// (pubsub/) when wired. Distinct from the Redis-style fire-and-forget
// api.PubSubService ("pubsub").
package pubsub

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

type Service struct {
	mu      sync.Mutex
	log     map[string][]*api.PubSubEvent // full topic -> events by revision
	offsets map[string]uint64             // consumer\x00topic -> revision
	kv      api.KVService
	now     func() time.Time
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

func NewService(opts ...Option) *Service {
	s := &Service{log: map[string][]*api.PubSubEvent{}, offsets: map[string]uint64{}, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

func fullTopic(tenant, topic string) string {
	if tenant == "" {
		return topic
	}
	return tenant + "/" + topic
}

func (s *Service) Load(ctx context.Context) error {
	if s.kv == nil {
		return nil
	}
	items, _, err := s.kv.Scan(ctx, "pubsub/", 100000, "")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, raw := range items {
		switch {
		case strings.HasPrefix(key, "pubsub/log/"):
			var ev api.PubSubEvent
			if json.Unmarshal(raw, &ev) == nil {
				ft := fullTopic(ev.Tenant, ev.Topic)
				s.log[ft] = append(s.log[ft], &ev)
			}
		case strings.HasPrefix(key, "pubsub/offset/"):
			var rev uint64
			if json.Unmarshal(raw, &rev) == nil {
				s.offsets[strings.TrimPrefix(key, "pubsub/offset/")] = rev
			}
		}
	}
	for ft := range s.log {
		sort.Slice(s.log[ft], func(i, j int) bool { return s.log[ft][i].Revision < s.log[ft][j].Revision })
	}
	return nil
}

func (s *Service) Publish(ctx context.Context, tenant, topic, typ string, payload map[string]any) (*api.PubSubEvent, error) {
	if topic == "" {
		return nil, fmt.Errorf("pubsub: topic required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ft := fullTopic(tenant, topic)
	ev := &api.PubSubEvent{Topic: topic, Tenant: tenant, Type: typ, Payload: payload,
		Revision: uint64(len(s.log[ft])) + 1, PublishedAt: s.now()}
	s.log[ft] = append(s.log[ft], ev)
	if s.kv != nil {
		if raw, err := json.Marshal(ev); err == nil {
			_ = s.kv.Put(ctx, fmt.Sprintf("pubsub/log/%s/%020d", ft, ev.Revision), raw)
		}
	}
	cp := *ev
	return &cp, nil
}

func (s *Service) PublishCDC(ctx context.Context, tenant string, change api.CDCChange) (*api.PubSubEvent, error) {
	if change.Entity == "" || change.Key == "" {
		return nil, fmt.Errorf("pubsub: CDC change needs entity and key")
	}
	switch change.Op {
	case "insert", "update", "delete":
	default:
		return nil, fmt.Errorf("pubsub: CDC op %q not in insert|update|delete", change.Op)
	}
	return s.Publish(ctx, tenant, "cdc."+change.Entity, "cdc."+change.Op, map[string]any{
		"entity": change.Entity, "op": change.Op, "key": change.Key,
		"before": change.Before, "after": change.After,
	})
}

func (s *Service) Replay(tenant, topic string, fromRevision uint64, max int) ([]*api.PubSubEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*api.PubSubEvent
	for _, ev := range s.log[fullTopic(tenant, topic)] {
		if ev.Revision > fromRevision {
			cp := *ev
			out = append(out, &cp)
			if max > 0 && len(out) >= max {
				break
			}
		}
	}
	return out, nil
}

func (s *Service) Offset(consumer, tenant, topic string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.offsets[consumer+"\x00"+fullTopic(tenant, topic)]
}

func (s *Service) Poll(consumer, tenant, topic string, max int) ([]*api.PubSubEvent, error) {
	return s.Replay(tenant, topic, s.Offset(consumer, tenant, topic), max)
}

func (s *Service) Commit(consumer, tenant, topic string, revision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := consumer + "\x00" + fullTopic(tenant, topic)
	if revision < s.offsets[key] {
		return fmt.Errorf("pubsub: offset regression %d < %d refused", revision, s.offsets[key])
	}
	s.offsets[key] = revision
	if s.kv != nil {
		if raw, err := json.Marshal(revision); err == nil {
			_ = s.kv.Put(context.Background(), "pubsub/offset/"+key, raw)
		}
	}
	return nil
}

func (s *Service) LatestRevision(tenant, topic string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.log[fullTopic(tenant, topic)]))
}

var _ api.PubSubLogService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "pubsub"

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
func (p *Plugin) ConfigSchema() map[string]any   { return map[string]any{} }
func (p *Plugin) Capabilities() []string {
	return []string{"pubsub.publish", "pubsub.subscribe", "cdc.publish"}
}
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
	if err := svc.Load(ctx); err != nil {
		return err
	}
	return k.Registry().Provide("pubsub-log", api.PubSubLogService(svc))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error  { return nil }
func (p *Plugin) Health() api.Health          { return api.Health{Status: "ok"} }

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
