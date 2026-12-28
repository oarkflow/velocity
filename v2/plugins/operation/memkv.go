// Package operation implements the Operation registry plugin ("operation")
// plus the shared in-memory KV fallback other operations plugins use in
// tests/examples when no "kv" service is wired.
package operation

import (
	"context"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// MemKV is a concurrency-safe in-memory api.KVService.
type MemKV struct {
	mu sync.RWMutex
	m  map[string]memEntry
}
type memEntry struct {
	v   []byte
	exp time.Time
}

func NewMemKV() *MemKV { return &MemKV{m: map[string]memEntry{}} }

func (s *MemKV) Put(_ context.Context, k string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = memEntry{v: append([]byte(nil), v...)}
	return nil
}
func (s *MemKV) PutWithTTL(_ context.Context, k string, v []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = memEntry{v: append([]byte(nil), v...), exp: time.Now().Add(ttl)}
	return nil
}
func (s *MemKV) Get(_ context.Context, k string) ([]byte, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.m[k]
	if !ok || (!e.exp.IsZero() && time.Now().After(e.exp)) {
		return nil, false, nil
	}
	return append([]byte(nil), e.v...), true, nil
}
func (s *MemKV) Delete(_ context.Context, k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}
func (s *MemKV) Exists(ctx context.Context, k string) (bool, error) {
	_, ok, err := s.Get(ctx, k)
	return ok, err
}
func (s *MemKV) Incr(_ context.Context, k string, delta int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var cur int64
	if e, ok := s.m[k]; ok {
		for _, c := range string(e.v) {
			if c >= '0' && c <= '9' {
				cur = cur*10 + int64(c-'0')
			}
		}
		if strings.HasPrefix(string(e.v), "-") {
			cur = -cur
		}
	}
	cur += delta
	s.m[k] = memEntry{v: []byte(intString(cur))}
	return cur, nil
}
func intString(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
func (s *MemKV) Keys(_ context.Context, pattern string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for k := range s.m {
		if ok, _ := path.Match(pattern, k); ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}
func (s *MemKV) Scan(_ context.Context, prefix string, limit int, cursor string) (map[string][]byte, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var keys []string
	for k, e := range s.m {
		if strings.HasPrefix(k, prefix) && k > cursor &&
			(e.exp.IsZero() || time.Now().Before(e.exp)) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	next := ""
	if limit > 0 && len(keys) > limit {
		next = keys[limit-1]
		keys = keys[:limit]
	}
	out := map[string][]byte{}
	for _, k := range keys {
		out[k] = append([]byte(nil), s.m[k].v...)
	}
	return out, next, nil
}

var _ api.KVService = (*MemKV)(nil)
