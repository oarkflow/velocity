package replication

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// fanoutQueueSize bounds the best-effort replication queue; once full,
// new events are dropped (logged) rather than blocking the publisher,
// matching the eventually-consistent, best-effort framing in doc.go.
const fanoutQueueSize = 1024

// replicaMsg wraps an observed mutation event for the wire.
type replicaMsg struct {
	Topic   string `json:"topic"`
	Payload []byte `json:"payload"`
	// Apply fields (v2.1): actual mutation, not just event metadata.
	Op        string `json:"op,omitempty"` // kv.put, kv.delete, object.put, object.delete
	Key       string `json:"key,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Value     []byte `json:"value,omitempty"`
	Origin    string `json:"origin,omitempty"`
	Seq       uint64 `json:"seq,omitempty"`
	Timestamp int64  `json:"ts,omitempty"` // unix nano, LWW tie-break with Origin
}
type replicaApplyCtxKey struct{}

// fanout subscribes to kv/object mutation events on the kernel event bus
// and asynchronously replicates them to every other known cluster member
// via Transport, exactly like plugins/compliance observes those same
// events for audit purposes — neither kv nor object plugins import or
// know about this fanout.
type fanout struct {
	membership *Membership
	transport  *Transport
	log        api.Logger
	kv         api.KVService
	object     api.ObjectService
	seq        atomic.Uint64
	mu         sync.Mutex
	seen       map[string]bool
	versions   map[string]int64 // key -> last applied ts
	queue      chan replicaMsg
	done       chan struct{}
	stopOnce   sync.Once
}

func newFanout(mem *Membership, t *Transport, log api.Logger) *fanout {
	return &fanout{
		membership: mem,
		transport:  t,
		log:        log,
		seen:       map[string]bool{},
		versions:   map[string]int64{},
		queue:      make(chan replicaMsg, fanoutQueueSize),
		done:       make(chan struct{}),
	}
}

func (f *fanout) subscribe(bus api.EventBus) {
	topics := []string{
		api.TopicKVPut, api.TopicKVDelete,
		api.TopicObjectPut, api.TopicObjectDelete,
	}
	for _, topic := range topics {
		t := topic
		bus.Subscribe(t, func(ctx context.Context, ev api.Event) {
			if ctx.Value(replicaApplyCtxKey{}) != nil {
				return // applying a replica; do not echo
			}
			payload, err := json.Marshal(ev.Payload)
			if err != nil {
				return
			}
			msg := replicaMsg{Topic: t, Payload: payload, Origin: f.membership.self.ID, Seq: f.seq.Add(1), Timestamp: time.Now().UnixNano()}
			if m, ok := ev.Payload.(map[string]any); ok {
				if k, ok := m["key"].(string); ok {
					msg.Key = k
				}
				if b, ok := m["bucket"].(string); ok {
					msg.Bucket = b
				}
			}
			switch t {
			case api.TopicKVPut:
				msg.Op = "kv.put"
				if f.kv != nil && msg.Key != "" {
					if v, ok, err := f.kv.Get(context.Background(), msg.Key); err == nil && ok {
						msg.Value = v
					} else {
						return
					}
				}
			case api.TopicKVDelete:
				msg.Op = "kv.delete"
			case api.TopicObjectPut:
				msg.Op = "object.put"
				if f.object != nil && msg.Bucket != "" && msg.Key != "" {
					body, _, err := f.object.GetObject(context.Background(), msg.Bucket, msg.Key, "")
					if err != nil {
						return
					}
					data, err := io.ReadAll(io.LimitReader(body, 64<<20))
					body.Close()
					if err != nil {
						return
					}
					msg.Value = data
				}
			case api.TopicObjectDelete:
				msg.Op = "object.delete"
			}
			select {
			case f.queue <- msg:
			default:
				if f.log != nil {
					f.log.Warn("replication: fanout queue full, dropping event", "topic", t)
				}
			}
		})
	}
}

func (f *fanout) start() {
	go f.loop()
}

func (f *fanout) stop() {
	f.stopOnce.Do(func() { close(f.done) })
}

func (f *fanout) loop() {
	for {
		select {
		case <-f.done:
			return
		case msg := <-f.queue:
			f.replicate(msg)
		}
	}
}

func (f *fanout) replicate(msg replicaMsg) {
	data, err := json.Marshal(frameEnvelope{Kind: "replica", Replica: &msg})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, n := range f.membership.Members() {
		if n.ID == f.membership.self.ID {
			continue
		}
		if err := f.transport.Send(ctx, n, data); err != nil && f.log != nil {
			f.log.Warn("replication: fanout send failed", "target", n.ID, "err", err)
		}
	}
}

// HandleReplica applies the replicated mutation locally (dedup + LWW).
func (f *fanout) HandleReplica(from api.NodeInfo, msg replicaMsg) {
	if msg.Origin == "" {
		msg.Origin = from.ID
	}
	if msg.Origin == f.membership.self.ID {
		return
	}
	f.mu.Lock()
	dedupKey := fmt.Sprintf("%s:%d", msg.Origin, msg.Seq)
	if msg.Seq != 0 && f.seen[dedupKey] {
		f.mu.Unlock()
		return
	}
	if msg.Seq != 0 {
		if len(f.seen) > 100000 {
			f.seen = map[string]bool{}
		}
		f.seen[dedupKey] = true
	}
	verKey := msg.Op + ":" + msg.Bucket + "/" + msg.Key
	if msg.Timestamp != 0 && msg.Timestamp < f.versions[verKey] {
		f.mu.Unlock()
		return
	}
	if msg.Timestamp != 0 {
		f.versions[verKey] = msg.Timestamp
	}
	f.mu.Unlock()

	ctx := context.WithValue(context.Background(), replicaApplyCtxKey{}, true)
	var err error
	switch msg.Op {
	case "kv.put":
		if f.kv == nil || msg.Key == "" {
			err = fmt.Errorf("kv not configured")
		} else {
			err = f.kv.Put(ctx, msg.Key, msg.Value)
		}
	case "kv.delete":
		if f.kv == nil || msg.Key == "" {
			err = fmt.Errorf("kv not configured")
		} else {
			err = f.kv.Delete(ctx, msg.Key)
		}
	case "object.put":
		if f.object == nil || msg.Bucket == "" || msg.Key == "" {
			err = fmt.Errorf("object not configured")
		} else {
			_ = f.object.CreateBucket(ctx, msg.Bucket)
			_, err = f.object.PutObject(ctx, msg.Bucket, msg.Key, bytes.NewReader(msg.Value), api.ObjectMeta{Bucket: msg.Bucket, Key: msg.Key})
		}
	case "object.delete":
		if f.object == nil {
			err = fmt.Errorf("object not configured")
		} else {
			err = f.object.DeleteObject(ctx, msg.Bucket, msg.Key, "", false)
		}
	default:
		// Legacy metadata-only replica: cannot apply, log loudly.
		if f.log != nil {
			f.log.Warn("replication: replica without apply op ignored", "from", from.ID, "topic", msg.Topic)
		}
		return
	}
	if err != nil && f.log != nil {
		f.log.Warn("replication: apply failed", "op", msg.Op, "key", msg.Key, "err", err)
	}
}
