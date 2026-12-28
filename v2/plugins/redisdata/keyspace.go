package redisdata

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Shared keyspace registry: one meta record per user key holding its
// structure type and absolute expiry, so list/set/hash/zset share one
// keyspace with Redis WRONGTYPE semantics and TTL. (Raw KV string keys
// live in the kv/ namespace and are not visible here — documented limit.)
// Keys/members/fields are percent-escaped (% and /) so slash-containing
// names cannot collide. Tenant ctx scopes every key.

func tenantPrefix(ctx context.Context) string {
	if tenant, ok := api.TenantFromContext(ctx); ok && tenant != "" {
		return "tenant/" + tenant + "/"
	}
	return ""
}

func escapeBytes(b []byte) []byte {
	var out bytes.Buffer
	for _, c := range b {
		switch c {
		case '%':
			out.WriteString("%25")
		case '/':
			out.WriteString("%2F")
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

func unescapeBytes(b []byte) []byte {
	s := string(b)
	s = strings.ReplaceAll(s, "%2F", "/")
	s = strings.ReplaceAll(s, "%25", "%")
	return []byte(s)
}

func escapeSeg(s string) string { return string(escapeBytes([]byte(s))) }

func structPrefix(ctx context.Context, typ, key string) string {
	return tenantPrefix(ctx) + "redisdata/" + typ + "/" + escapeSeg(key) + "/"
}

func registryKey(ctx context.Context, key string) []byte {
	return []byte(tenantPrefix(ctx) + "redisdata/meta/" + escapeSeg(key))
}

type keyMeta struct {
	typ    string
	expiry int64 // unix nano, 0 = none
}

func (p *Plugin) loadKeyMeta(ctx context.Context, key string) (keyMeta, bool, error) {
	v, ok, err := p.storage.Get(ctx, registryKey(ctx, key))
	if err != nil || !ok {
		return keyMeta{}, ok, err
	}
	parts := strings.SplitN(string(v), "|", 2)
	m := keyMeta{typ: parts[0]}
	if len(parts) == 2 {
		m.expiry, _ = strconv.ParseInt(parts[1], 10, 64)
	}
	return m, true, nil
}

func registryOp(ctx context.Context, key, typ string, expiry int64) api.BatchOp {
	return api.BatchOp{Entry: api.Entry{Key: registryKey(ctx, key), Value: []byte(typ + "|" + strconv.FormatInt(expiry, 10))}}
}

func registryDeleteOp(ctx context.Context, key string) api.BatchOp {
	return api.BatchOp{Delete: true, Entry: api.Entry{Key: registryKey(ctx, key)}}
}

// checkTypeLocked validates type and lazy expiry. Caller holds p.mu.
// Returns (expiry, registryExists, error).
func (p *Plugin) checkTypeLocked(ctx context.Context, key, want string) (int64, bool, error) {
	if key == "" {
		return 0, false, fmt.Errorf("redisdata: key must not be empty")
	}
	m, ok, err := p.loadKeyMeta(ctx, key)
	if err != nil {
		return 0, false, err
	}
	if !ok {
		return 0, false, nil
	}
	if m.expiry > 0 && time.Now().UnixNano() >= m.expiry {
		if err := p.deleteStructureLocked(ctx, key, m.typ); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}
	if want != "" && m.typ != want {
		return 0, true, api.ErrWrongType
	}
	return m.expiry, true, nil
}

func (p *Plugin) deleteStructureLocked(ctx context.Context, key, typ string) error {
	var ops []api.BatchOp
	if typ != "" {
		it, err := p.storage.Scan(ctx, []byte(structPrefix(ctx, typ, key)))
		if err != nil {
			return err
		}
		for it.Next() {
			ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: append([]byte(nil), it.Key()...)}})
		}
		if err := it.Err(); err != nil {
			it.Close()
			return err
		}
		it.Close()
	}
	ops = append(ops, registryDeleteOp(ctx, key))
	return p.storage.Batch(ctx, ops)
}

func (p *Plugin) inferTypeLocked(ctx context.Context, key string) (string, error) {
	for _, typ := range []string{"list", "set", "hash", "zset"} {
		it, err := p.storage.Scan(ctx, []byte(structPrefix(ctx, typ, key)))
		if err != nil {
			return "", err
		}
		found := it.Next()
		it.Close()
		if found {
			return typ, nil
		}
	}
	return "", nil
}

func (p *Plugin) countPrefix(ctx context.Context, prefix []byte) (int64, error) {
	it, err := p.storage.Scan(ctx, prefix)
	if err != nil {
		return 0, err
	}
	defer it.Close()
	var n int64
	for it.Next() {
		n++
	}
	return n, it.Err()
}

// --- api.KeyspaceService ---

func (p *Plugin) Type(ctx context.Context, key string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists, err := p.checkTypeLocked(ctx, key, ""); err != nil {
		return "", err
	} else if exists {
		m, _, err := p.loadKeyMeta(ctx, key)
		return m.typ, err
	}
	typ, err := p.inferTypeLocked(ctx, key)
	if err != nil || typ == "" {
		return "none", err
	}
	return typ, nil
}

func (p *Plugin) Expire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, fmt.Errorf("redisdata: expire TTL must be positive")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	typ, err := p.TypeLocked(ctx, key)
	if err != nil || typ == "none" {
		return false, err
	}
	expiry := time.Now().Add(ttl).UnixNano()
	return true, p.storage.Batch(ctx, []api.BatchOp{registryOp(ctx, key, typ, expiry)})
}

// TypeLocked is Type without locking (caller holds p.mu).
func (p *Plugin) TypeLocked(ctx context.Context, key string) (string, error) {
	if _, exists, err := p.checkTypeLocked(ctx, key, ""); err != nil {
		return "", err
	} else if exists {
		m, _, err := p.loadKeyMeta(ctx, key)
		return m.typ, err
	}
	typ, err := p.inferTypeLocked(ctx, key)
	if err != nil || typ == "" {
		return "none", err
	}
	return typ, nil
}

func (p *Plugin) TTL(ctx context.Context, key string) (time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	expiry, exists, err := p.checkTypeLocked(ctx, key, "")
	if err != nil {
		return 0, err
	}
	if !exists {
		if typ, err := p.inferTypeLocked(ctx, key); err != nil {
			return 0, err
		} else if typ == "" {
			return -2 * time.Second, nil
		}
		return -1 * time.Second, nil
	}
	if expiry == 0 {
		return -1 * time.Second, nil
	}
	return time.Until(time.Unix(0, expiry)), nil
}

func (p *Plugin) DeleteKey(ctx context.Context, key string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	typ, err := p.TypeLocked(ctx, key)
	if err != nil || typ == "none" {
		return false, err
	}
	return true, p.deleteStructureLocked(ctx, key, typ)
}

func (p *Plugin) ExistsKey(ctx context.Context, key string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	typ, err := p.TypeLocked(ctx, key)
	return typ != "none", err
}

var _ api.KeyspaceService = (*Plugin)(nil)
