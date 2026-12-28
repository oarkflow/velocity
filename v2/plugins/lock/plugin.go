// Package lock implements Velocity v2's "lock" plugin: a TTL-based lock
// service, ported from v1's pkg/lock (VelocityLocker/LockManager).
//
// Correctness note (read before relying on this for cross-process
// mutual exclusion): v1's VelocityLocker itself was not a true atomic
// compare-and-swap primitive either — it did a Get, checked the parsed
// expiry, and then a separate Put, with a race window between the two
// visible to any other caller doing the same sequence concurrently. This
// plugin makes the SAME lock correct WITHIN one process by guarding the
// Get-check-Put sequence with an in-memory per-key mutex (via a single
// package-level striped lock map), which v1 did not have at all. Across
// multiple processes/nodes sharing the same underlying storage, the same
// race v1 had still exists here, because api.KVService has no atomic
// "put if absent" primitive to build a real distributed CAS on — closing
// that gap needs a StorageBackend-level compare-and-swap operation, which
// is out of scope for this pass and noted as a follow-up.
package lock

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

var (
	ErrLockAlreadyAcquired = errors.New("lock: already acquired by another holder")
	ErrLockNotHeld         = errors.New("lock: not held")
	ErrLockExpired         = errors.New("lock: expired")
)

const keyPrefix = "lock:"

// Plugin implements api.Plugin + api.LockService atop a looked-up
// api.KVService.
type Plugin struct {
	kvDep string
	kv    api.KVService

	// mu guards the whole Acquire/Release/Renew/IsLocked critical section
	// per-process (see package doc). A single mutex, not a per-key striped
	// map, is used deliberately for simplicity — lock operations are
	// expected to be infrequent and short, so one mutex is not a
	// meaningful bottleneck; a striped map would be a natural follow-up if
	// profiling ever shows otherwise.
	mu       sync.Mutex
	fenceSeq int64
}

// NewPlugin constructs the lock plugin. kvDep selects which plugin's
// Dependencies() ordering this waits on for boot purposes (default "kv");
// the service is always looked up under the fixed name "kv".
func NewPlugin(kvDep string) *Plugin {
	if kvDep == "" {
		kvDep = "kv"
	}
	return &Plugin{kvDep: kvDep}
}

func (p *Plugin) Name() string           { return "lock" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return []string{p.kvDep} }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	svc, ok := k.Registry().Lookup("kv")
	if !ok {
		return fmt.Errorf("lock: required service %q (kv) not registered", "kv")
	}
	kv, ok := svc.(api.KVService)
	if !ok {
		return fmt.Errorf("lock: service %q does not implement api.KVService", "kv")
	}
	p.kv = kv
	return k.Registry().Provide("lock", p)
}

func (p *Plugin) Start(ctx context.Context) error { return nil }
func (p *Plugin) Stop(ctx context.Context) error  { return nil }
func (p *Plugin) Health() api.Health              { return api.Health{Status: "ok"} }

var _ api.Plugin = (*Plugin)(nil)
var _ api.LockService = (*Plugin)(nil)

func lockKey(key string) string { return keyPrefix + key }

type lockRecord struct {
	Owner   string    `json:"owner"`
	Fence   int64     `json:"fence"`
	Expires time.Time `json:"expires"`
}

func (p *Plugin) currentRecord(ctx context.Context, key string) (lockRecord, bool, error) {
	val, ok, err := p.kv.Get(ctx, lockKey(key))
	if err != nil {
		return lockRecord{}, false, err
	}
	if !ok {
		return lockRecord{}, false, nil
	}
	var rec lockRecord
	if err := json.Unmarshal(val, &rec); err == nil && rec.Owner != "" {
		return rec, true, nil
	}
	// legacy bare expiry: treat as held by unknown owner (cannot be released by handle)
	exp, err := time.Parse(time.RFC3339Nano, string(val))
	if err != nil {
		return lockRecord{}, false, fmt.Errorf("lock: corrupt lock value for %q", key)
	}
	return lockRecord{Owner: "legacy-unknown", Expires: exp}, true, nil
}
func (p *Plugin) Acquire(ctx context.Context, key string, ttl time.Duration) (api.LockHandle, error) {
	if key == "" {
		return nil, fmt.Errorf("lock: key required")
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("lock: ttl must be positive")
	}
	if ttl > 24*time.Hour {
		return nil, fmt.Errorf("lock: ttl exceeds 24h")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, held, err := p.currentRecord(ctx, key)
	if err != nil {
		return nil, err
	}
	if held && time.Now().Before(rec.Expires) {
		return nil, ErrLockAlreadyAcquired
	}
	ownerBytes := make([]byte, 16)
	if _, err := rand.Read(ownerBytes); err != nil {
		return nil, err
	}
	owner := hex.EncodeToString(ownerBytes)
	p.fenceSeq++
	fence := p.fenceSeq
	if rec.Fence >= fence {
		fence = rec.Fence + 1
		p.fenceSeq = fence
	}
	newRec := lockRecord{Owner: owner, Fence: fence, Expires: time.Now().Add(ttl)}
	data, _ := json.Marshal(newRec)
	// Use KV TTL when available so expired locks self-clean.
	if err := p.kv.PutWithTTL(ctx, lockKey(key), data, ttl); err != nil {
		// fallback plain Put
		if err2 := p.kv.Put(ctx, lockKey(key), data); err2 != nil {
			return nil, fmt.Errorf("lock: acquire: %w", err2)
		}
	}
	return &handle{p: p, key: key, owner: owner, fence: fence}, nil
}
func (p *Plugin) IsLocked(ctx context.Context, key string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, held, err := p.currentRecord(ctx, key)
	if err != nil {
		return false, err
	}
	return held && time.Now().Before(rec.Expires), nil
}
func (p *Plugin) release(ctx context.Context, key, owner string, fence int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, held, err := p.currentRecord(ctx, key)
	if err != nil {
		return err
	}
	if !held {
		return ErrLockNotHeld
	}
	if rec.Owner != owner || rec.Fence != fence {
		return fmt.Errorf("lock: stale holder cannot release lock held by another owner")
	}
	if time.Now().After(rec.Expires) {
		return ErrLockExpired
	}
	return p.kv.Delete(ctx, lockKey(key))
}
func (p *Plugin) renew(ctx context.Context, key, owner string, fence int64, ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("lock: ttl must be positive")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, held, err := p.currentRecord(ctx, key)
	if err != nil {
		return err
	}
	if !held {
		return ErrLockNotHeld
	}
	if rec.Owner != owner || rec.Fence != fence {
		return fmt.Errorf("lock: stale holder cannot renew lock held by another owner")
	}
	if time.Now().After(rec.Expires) {
		return ErrLockExpired
	}
	rec.Expires = time.Now().Add(ttl)
	data, _ := json.Marshal(rec)
	if err := p.kv.PutWithTTL(ctx, lockKey(key), data, ttl); err != nil {
		return p.kv.Put(ctx, lockKey(key), data)
	}
	return nil
}

type handle struct {
	p     *Plugin
	key   string
	owner string
	fence int64
}

func (h *handle) Release(ctx context.Context) error { return h.p.release(ctx, h.key, h.owner, h.fence) }
func (h *handle) Renew(ctx context.Context, ttl time.Duration) error {
	return h.p.renew(ctx, h.key, h.owner, h.fence, ttl)
}
func (h *handle) Owner() string       { return h.owner }
func (h *handle) FencingToken() int64 { return h.fence }

var _ api.LockHandle = (*handle)(nil)
var _ api.FencingLockHandle = (*handle)(nil)
