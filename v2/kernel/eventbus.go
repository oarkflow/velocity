package kernel

import (
	"context"
	"sort"
	"sync"

	"github.com/oarkflow/velocity/v2/api"
)

// eventBus is the default api.EventBus: synchronous dispatch in
// subscription order (deterministic — previously map-random), panic
// recovery per handler. Authenticated source identity is enforced by
// the per-plugin facade (facade.go), which overwrites Event.Source
// with the publishing plugin's name; direct host Publish calls keep
// the Source they set (the host is trusted).
type eventBus struct {
	mu       sync.RWMutex
	handlers map[string]map[uint64]api.Handler
	nextID   uint64
	log      api.Logger
}

func newEventBus(log api.Logger) *eventBus {
	return &eventBus{handlers: make(map[string]map[uint64]api.Handler), log: log}
}

type subscription struct {
	bus   *eventBus
	topic string
	id    uint64
	once  sync.Once
}

func (s *subscription) Unsubscribe() {
	s.once.Do(func() {
		s.bus.mu.Lock()
		defer s.bus.mu.Unlock()
		delete(s.bus.handlers[s.topic], s.id)
	})
}

func (b *eventBus) Subscribe(topic string, h api.Handler) api.Subscription {
	if h == nil {
		// Previously this panicked later, at publish time.
		h = func(context.Context, api.Event) {}
		if b.log != nil {
			b.log.Warn("event subscribe with nil handler ignored", "topic", topic)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.handlers[topic] == nil {
		b.handlers[topic] = make(map[uint64]api.Handler)
	}
	b.nextID++
	id := b.nextID
	b.handlers[topic][id] = h
	return &subscription{bus: b, topic: topic, id: id}
}

func (b *eventBus) Publish(ctx context.Context, ev api.Event) {
	b.mu.RLock()
	topicHandlers := b.handlers[ev.Topic]
	if len(topicHandlers) == 0 {
		b.mu.RUnlock()
		return
	}
	ids := make([]uint64, 0, len(topicHandlers))
	for id := range topicHandlers {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	handlers := make([]api.Handler, 0, len(ids))
	for _, id := range ids {
		handlers = append(handlers, topicHandlers[id])
	}
	b.mu.RUnlock()

	for _, h := range handlers {
		b.invoke(ctx, ev, h)
	}
}

// HasSubscribers lets hot paths skip building event payloads when
// nobody is listening (queried via type assertion by producers).
func (b *eventBus) HasSubscribers(topic string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.handlers[topic]) > 0
}

func (b *eventBus) invoke(ctx context.Context, ev api.Event, h api.Handler) {
	defer func() {
		if r := recover(); r != nil && b.log != nil {
			b.log.Error("event handler panicked", "topic", ev.Topic, "source", ev.Source, "recover", r)
		}
	}()
	h(ctx, ev)
}

var _ api.EventBus = (*eventBus)(nil)
