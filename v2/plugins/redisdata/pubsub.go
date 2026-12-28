package redisdata

import (
	"context"

	"github.com/oarkflow/velocity/v2/api"
)

const pubsubBufferSize = 64

func channelKey(ctx context.Context, channel string) string {
	return tenantPrefix(ctx) + channel
}

// Publish sends non-blockingly while holding psMu: unsubscribe closes the
// channel under the same lock, so send-on-closed is impossible. Payload
// is copied per subscriber.
func (p *Plugin) Publish(ctx context.Context, channel string, payload []byte) (int64, error) {
	p.psMu.Lock()
	defer p.psMu.Unlock()
	var delivered int64
	for _, ch := range p.psSubs[channelKey(ctx, channel)] {
		msg := api.PubSubMessage{Channel: channel, Payload: append([]byte(nil), payload...)}
		select {
		case ch <- msg:
			delivered++
		default:
			if p.log != nil {
				p.log.Warn("redisdata: pubsub subscriber buffer full, dropping message", "channel", channel)
			}
		}
	}
	return delivered, nil
}

func (p *Plugin) Subscribe(ctx context.Context, channel string) (<-chan api.PubSubMessage, func(), error) {
	ch := make(chan api.PubSubMessage, pubsubBufferSize)
	ck := channelKey(ctx, channel)
	p.psMu.Lock()
	if p.psSubs == nil {
		p.psSubs = make(map[string]map[uint64]chan api.PubSubMessage)
	}
	if p.psSubs[ck] == nil {
		p.psSubs[ck] = make(map[uint64]chan api.PubSubMessage)
	}
	p.psNextID++
	id := p.psNextID
	p.psSubs[ck][id] = ch
	p.psMu.Unlock()

	var closed bool
	unsubscribe := func() {
		p.psMu.Lock()
		defer p.psMu.Unlock()
		if closed {
			return
		}
		closed = true
		if subs, ok := p.psSubs[ck]; ok {
			if _, present := subs[id]; present {
				delete(subs, id)
				close(ch)
			}
			if len(subs) == 0 {
				delete(p.psSubs, ck)
			}
		}
	}
	return ch, unsubscribe, nil
}

func (p *Plugin) closeAllSubs() {
	p.psMu.Lock()
	defer p.psMu.Unlock()
	for ck, subs := range p.psSubs {
		for _, ch := range subs {
			close(ch)
		}
		delete(p.psSubs, ck)
	}
}

func (p *Plugin) ActiveSubscriptions() int {
	p.psMu.Lock()
	defer p.psMu.Unlock()
	n := 0
	for _, subs := range p.psSubs {
		n += len(subs)
	}
	return n
}
