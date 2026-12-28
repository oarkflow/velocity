// Package mem implements a pure in-memory api.StorageBackend: no WAL, no
// disk I/O, no durability across process restarts. Intended for tests and
// for embedding Velocity v2 where durability is handled by the host
// application itself.
//
// ScanFrom is seekable: keys are kept in a sorted slice (insertion on
// first write), so a paginated page costs O(log n + page), not a full
// collect+sort of the map per page. Optional max-keys/max-bytes bounds
// evict least-recently-used entries (Redis maxmemory-style, allkeys-lru);
// expired entries are reaped lazily and on a throttled sweep.
package mem

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

type entryValue struct {
	value     []byte
	expiresAt int64
	elem      *list.Element // LRU position (value = key string)
}

// Engine is the concrete in-memory api.StorageBackend.
type Engine struct {
	mu         sync.RWMutex
	index      map[string]entryValue
	sortedKeys []string
	lru        *list.List // front = least recently used
	bytes      int64
	maxKeys    int
	maxBytes   int64
	closed     bool
	lastReap   time.Time
}

// Option configures an Engine.
type Option func(*Engine)

// WithMaxKeys bounds entry count (0 = unbounded), evicting LRU entries.
func WithMaxKeys(n int) Option { return func(e *Engine) { e.maxKeys = n } }

// WithMaxBytes bounds summed key+value bytes (0 = unbounded), evicting LRU.
func WithMaxBytes(n int64) Option { return func(e *Engine) { e.maxBytes = n } }

// NewEngine constructs an empty in-memory engine.
func NewEngine(opts ...Option) *Engine {
	e := &Engine{index: make(map[string]entryValue), lru: list.New()}
	for _, o := range opts {
		o(e)
	}
	return e
}

func nowExpiry(ttl time.Duration) int64 {
	if ttl <= 0 {
		return 0
	}
	return time.Now().Add(ttl).UnixNano()
}

func isExpired(expiresAt int64) bool {
	return expiresAt != 0 && time.Now().UnixNano() >= expiresAt
}

func validateWrite(key []byte, ttl time.Duration) error {
	if len(key) == 0 {
		return errors.New("mem: key must not be empty")
	}
	if ttl < 0 {
		return fmt.Errorf("mem: TTL must not be negative (got %s)", ttl)
	}
	return nil
}

// removeLocked deletes key from every structure. Caller holds mu (write).
func (e *Engine) removeLocked(key string) {
	v, ok := e.index[key]
	if !ok {
		return
	}
	delete(e.index, key)
	e.bytes -= int64(len(key) + len(v.value))
	if v.elem != nil {
		e.lru.Remove(v.elem)
	}
	pos := sort.SearchStrings(e.sortedKeys, key)
	if pos < len(e.sortedKeys) && e.sortedKeys[pos] == key {
		e.sortedKeys = append(e.sortedKeys[:pos], e.sortedKeys[pos+1:]...)
	}
}

// ReapExpired removes expired entries, returning how many.
func (e *Engine) ReapExpired() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reapLocked()
}

func (e *Engine) reapLocked() int {
	e.lastReap = time.Now()
	n := 0
	for k, v := range e.index {
		if isExpired(v.expiresAt) {
			e.removeLocked(k)
			n++
		}
	}
	return n
}

func (e *Engine) maybeReapLocked() {
	if time.Since(e.lastReap) > time.Second {
		e.reapLocked()
	}
}

// evictLocked enforces maxKeys/maxBytes by evicting LRU entries, never
// the just-written protectKey unless it alone exceeds the bound.
func (e *Engine) evictLocked(protectKey string) {
	for (e.maxKeys > 0 && len(e.index) > e.maxKeys) || (e.maxBytes > 0 && e.bytes > e.maxBytes) {
		front := e.lru.Front()
		if front == nil {
			return
		}
		key := front.Value.(string)
		if key == protectKey {
			next := front.Next()
			if next == nil {
				return // single oversized entry: keep it, bound is soft here
			}
			key = next.Value.(string)
		}
		e.removeLocked(key)
	}
}

func (e *Engine) Get(ctx context.Context, key []byte) ([]byte, bool, error) {
	return e.GetString(ctx, string(key))
}

// GetString implements api.StringKeyedGetter.
func (e *Engine) GetString(ctx context.Context, key string) ([]byte, bool, error) {
	if e.maxKeys > 0 || e.maxBytes > 0 {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.getLocked(key, true)
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.getLocked(key, false)
}

// GetWithExpiry implements api.ExpiryGetter.
func (e *Engine) GetWithExpiry(ctx context.Context, key []byte) ([]byte, bool, int64, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	v, ok := e.index[string(key)]
	if !ok || isExpired(v.expiresAt) {
		return nil, false, 0, nil
	}
	out := make([]byte, len(v.value))
	copy(out, v.value)
	return out, true, v.expiresAt, nil
}

// GetInto implements api.BufferGetter.
func (e *Engine) GetInto(ctx context.Context, key string, dst []byte) ([]byte, bool, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	v, ok := e.index[key]
	if !ok || isExpired(v.expiresAt) {
		return dst[:0], false, nil
	}
	return append(dst[:0], v.value...), true, nil
}

func (e *Engine) getLocked(key string, touch bool) ([]byte, bool, error) {
	v, ok := e.index[key]
	if !ok || isExpired(v.expiresAt) {
		return nil, false, nil
	}
	if touch && v.elem != nil {
		e.lru.MoveToBack(v.elem)
	}
	out := make([]byte, len(v.value))
	copy(out, v.value)
	return out, true, nil
}

func (e *Engine) putLocked(key string, value []byte, ttl time.Duration) {
	val := make([]byte, len(value))
	copy(val, value)
	if old, ok := e.index[key]; ok {
		e.bytes -= int64(len(key) + len(old.value))
		if old.elem != nil {
			e.lru.MoveToBack(old.elem)
		}
		e.index[key] = entryValue{value: val, expiresAt: nowExpiry(ttl), elem: old.elem}
	} else {
		pos := sort.SearchStrings(e.sortedKeys, key)
		e.sortedKeys = append(e.sortedKeys, "")
		copy(e.sortedKeys[pos+1:], e.sortedKeys[pos:])
		e.sortedKeys[pos] = key
		elem := e.lru.PushBack(key)
		e.index[key] = entryValue{value: val, expiresAt: nowExpiry(ttl), elem: elem}
	}
	e.bytes += int64(len(key) + len(val))
	e.evictLocked(key)
}

func (e *Engine) Put(ctx context.Context, ent api.Entry) error {
	if err := validateWrite(ent.Key, ent.TTL); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return os.ErrClosed
	}
	e.maybeReapLocked()
	e.putLocked(string(ent.Key), ent.Value, ent.TTL)
	return nil
}

func (e *Engine) Delete(ctx context.Context, key []byte) error {
	if len(key) == 0 {
		return errors.New("mem: key must not be empty")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return os.ErrClosed
	}
	e.removeLocked(string(key))
	return nil
}

// Batch applies all ops under one lock hold: atomic and linearizable
// in-process (no crash durability to speak of in a memory engine).
func (e *Engine) Batch(ctx context.Context, ops []api.BatchOp) error {
	for _, op := range ops {
		if op.Delete {
			if len(op.Entry.Key) == 0 {
				return errors.New("mem: key must not be empty")
			}
		} else if err := validateWrite(op.Entry.Key, op.Entry.TTL); err != nil {
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return os.ErrClosed
	}
	e.maybeReapLocked()
	for _, op := range ops {
		if op.Delete {
			e.removeLocked(string(op.Entry.Key))
		} else {
			e.putLocked(string(op.Entry.Key), op.Entry.Value, op.Entry.TTL)
		}
	}
	return nil
}

func (e *Engine) Scan(ctx context.Context, prefix []byte) (api.Iterator, error) {
	return e.scanFrom(ctx, prefix, nil, 0)
}

// ScanFrom implements api.RangedScanner: binary seek into the sorted key
// list, then walk only until maxKeys live entries are collected.
func (e *Engine) ScanFrom(ctx context.Context, prefix, startKey []byte, maxKeys int) (api.Iterator, error) {
	return e.scanFrom(ctx, prefix, startKey, maxKeys)
}

func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for len(b) > 0 && b[len(b)-1] == 0xff {
		b = b[:len(b)-1]
	}
	if len(b) == 0 {
		return "", false
	}
	b[len(b)-1]++
	return string(b), true
}

func (e *Engine) scanFrom(ctx context.Context, prefix, startKey []byte, maxKeys int) (api.Iterator, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p := string(prefix)
	start := p
	if lo := string(startKey); lo > start {
		start = lo
	}
	pos := sort.SearchStrings(e.sortedKeys, start)
	hi := len(e.sortedKeys)
	if upper, ok := prefixUpperBound(p); ok {
		hi = sort.SearchStrings(e.sortedKeys, upper)
	}
	var keys []string
	var values [][]byte
	var expiries []int64
	for ; pos < hi; pos++ {
		k := e.sortedKeys[pos]
		if !strings.HasPrefix(k, p) {
			continue
		}
		v := e.index[k]
		if isExpired(v.expiresAt) {
			continue
		}
		cp := make([]byte, len(v.value))
		copy(cp, v.value)
		keys = append(keys, k)
		values = append(values, cp)
		expiries = append(expiries, v.expiresAt)
		if maxKeys > 0 && len(keys) >= maxKeys {
			break
		}
	}
	return &sliceIterator{keys: keys, values: values, expiries: expiries, pos: -1}, nil
}

type sliceIterator struct {
	keys     []string
	values   [][]byte
	expiries []int64
	pos      int
	keyBuf   []byte
}

func (it *sliceIterator) Next() bool {
	it.pos++
	return it.pos < len(it.keys)
}
func (it *sliceIterator) Key() []byte {
	if it.pos < 0 || it.pos >= len(it.keys) {
		return nil
	}
	it.keyBuf = append(it.keyBuf[:0], it.keys[it.pos]...)
	return it.keyBuf
}
func (it *sliceIterator) Value() []byte {
	if it.pos < 0 || it.pos >= len(it.values) {
		return nil
	}
	return it.values[it.pos]
}

// ExpiresAt implements api.ExpiryIterator.
func (it *sliceIterator) ExpiresAt() int64 {
	if it.pos < 0 || it.pos >= len(it.expiries) {
		return 0
	}
	return it.expiries[it.pos]
}
func (it *sliceIterator) Err() error   { return nil }
func (it *sliceIterator) Close() error { return nil }

type snapshot struct {
	data map[string]entryValue
}

func (s *snapshot) Get(key []byte) ([]byte, bool, error) {
	v, ok := s.data[string(key)]
	if !ok || isExpired(v.expiresAt) {
		return nil, false, nil
	}
	out := make([]byte, len(v.value))
	copy(out, v.value)
	return out, true, nil
}
func (s *snapshot) Release() {}

func (e *Engine) Snapshot(ctx context.Context) (api.Snapshot, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make(map[string]entryValue, len(e.index))
	for k, v := range e.index {
		val := make([]byte, len(v.value))
		copy(val, v.value)
		cp[k] = entryValue{value: val, expiresAt: v.expiresAt}
	}
	return &snapshot{data: cp}, nil
}

// Close marks the engine closed; further writes fail with os.ErrClosed.
// Reads of existing data remain available for orderly drain. Idempotent.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	return nil
}

var _ api.StorageBackend = (*Engine)(nil)
