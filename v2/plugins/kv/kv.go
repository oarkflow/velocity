// Package kv implements the Velocity v2 "kv" plugin: api.KVService built as
// a thin layer over whatever api.StorageBackend is registered under the
// service name "storage" (provided by storage-lsm or storage-mem).
//
// Ported/adapted from v1's velocity.go (Put/Get/GetInto/Exists/Delete/
// Incr/Decr/Keys/KeysPage/Scan) and kv_api_regression_test.go, with the
// direct memtable/SSTable access replaced by calls through
// api.StorageBackend so this plugin works unchanged against any backend.
package kv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/oarkflow/velocity/v2/api"
)

// ServiceName is the fixed Registry name this plugin provides its
// api.KVService under.
const ServiceName = "kv"

// ErrEmptyKey mirrors v1's guard against empty keys (v1 had a real
// &key[0] panic bug on empty keys, fixed shortly before this rework;
// reject it explicitly here instead).
var ErrEmptyKey = errors.New("kv: key must not be empty")

// ErrNegativeTTL is returned for ttl < 0 (previously: silently immortal).
var ErrNegativeTTL = errors.New("kv: TTL must not be negative")

// kvNamespace prefixes every user key in the shared StorageBackend
// (inside the tenant scope when a tenant is present:
// tenant/<id>/kv/<key>). Raw KV therefore cannot read or overwrite
// plugin-internal keys (b/…, document/…, search/…, secret/…) or another
// tenant's namespace (tenant/…) — those simply live elsewhere in the
// keyspace. Plugins that layer on KVService (sql, search, lock) keep
// working unchanged: their keys are namespaced consistently.
const kvNamespace = "kv/"

func storageKey(key string) string { return kvNamespace + key }

// storageKeyInto builds the namespaced key in caller scratch when it fits,
// avoiding an allocation on the GetInto hot path. The returned string
// aliases buf and must not be retained past the call (backends only look
// it up).
var keyBufPool = sync.Pool{New: func() any { b := make([]byte, 256); return &b }}

func storageKeyInto(key string, buf []byte) string {
	if len(kvNamespace)+len(key) > len(buf) {
		return kvNamespace + key
	}
	n := copy(buf, kvNamespace)
	n += copy(buf[n:], key)
	return unsafe.String(&buf[0], n)
}

// Plugin implements api.Plugin and api.KVService.
type Plugin struct {
	storageDep string

	storage api.StorageBackend
	events  api.EventBus
	log     api.Logger

	// crypto is non-nil only when this plugin's "encrypt" config is true
	// AND a CryptoProvider is registered under "crypto" — see Init. When
	// nil, seal/unseal are no-ops, so encryption adds zero behavior change
	// unless explicitly turned on. Only VALUES are encrypted, never keys:
	// encrypting keys would break prefix-based Scan/Keys entirely and is
	// out of scope for this pass.
	crypto api.CryptoProvider

	// incrMu is a coarse global lock guarding Incr's read-modify-write.
	// Correctness over concurrency granularity for this first pass; a
	// deployment with hot counters should shard this by key hash instead.
	incrMu sync.Mutex

	// watchMu guards activeWatches, an internal count exposed only for
	// tests to assert Watch/Close doesn't leak subscriptions.
	watchMu       sync.Mutex
	activeWatches int
	watchDropped  atomic.Int64

	// tenancy is non-nil only if a "tenancy" service is registered — see
	// Init. When nil, tenant key-prefixing (storageFor) still fully
	// isolates tenants from each other; only quota ENFORCEMENT is skipped
	// (a lighter-weight mode with isolation but no quota), matching the
	// documented api.TenantService doc comment.
	tenancy api.TenantService

	// tracer is non-nil only if a "tracing" service is registered — see
	// Init. When nil, every span-wrapping block below is a correctness
	// no-op (skipped entirely), so tracing adds zero behavior/overhead
	// unless a tracing plugin is actually enabled — same convention as
	// plugins/sql's Engine.tracer.
	tracer api.TracingService
}

// New constructs the kv plugin. storageDep names the storage plugin this
// one depends on for boot ordering (NOT the service-lookup name, which is
// always the fixed "storage"); it defaults to "storage-lsm" when empty.
func New(storageDep string) *Plugin {
	if storageDep == "" {
		storageDep = "storage-lsm"
	}
	return &Plugin{storageDep: storageDep}
}

func (p *Plugin) Name() string           { return "kv" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return []string{p.storageDep} }

// OptionalDependencies lists "crypto": if a crypto plugin is enabled in
// the manifest, the kernel Inits it before this one so the optional
// Registry.Lookup("crypto") below is never a boot-order race — same
// pattern as the object plugin's optional "erasure" dependency.
func (p *Plugin) OptionalDependencies() []string { return []string{"crypto", "tenancy", "tracing"} }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	svc, ok := k.Registry().Lookup("storage")
	if !ok {
		return fmt.Errorf("kv: required service %q not registered", "storage")
	}
	storage, ok := svc.(api.StorageBackend)
	if !ok {
		return fmt.Errorf("kv: service %q does not implement api.StorageBackend", "storage")
	}
	p.storage = storage
	p.events = k.Events()
	p.log = k.Logger()

	if k.Config().Scoped(p.Name()).Bool("encrypt", false) {
		svc, ok := k.Registry().Lookup("crypto")
		if !ok {
			return fmt.Errorf("kv: config \"encrypt\" is true but no \"crypto\" service is registered — enable a crypto-* plugin, or set encrypt to false")
		}
		cp, ok := svc.(api.CryptoProvider)
		if !ok {
			return fmt.Errorf("kv: service registered under \"crypto\" does not implement api.CryptoProvider")
		}
		p.crypto = cp
	}

	if svc, ok := k.Registry().Lookup("tenancy"); ok {
		ts, ok := svc.(api.TenantService)
		if !ok {
			return fmt.Errorf("kv: service %q does not implement api.TenantService (quota would silently be off)", "tenancy")
		}
		p.tenancy = ts
	}

	if svc, ok := k.Registry().Lookup("tracing"); ok {
		tr, ok := svc.(api.TracingService)
		if !ok {
			return fmt.Errorf("kv: service %q does not implement api.TracingService", "tracing")
		}
		p.tracer = tr
	}

	return k.Registry().Provide(ServiceName, api.KVService(p))
}

func (p *Plugin) Start(ctx context.Context) error { return nil }
func (p *Plugin) Stop(ctx context.Context) error  { return nil }

func (p *Plugin) Health() api.Health {
	if p.storage == nil {
		return api.Health{Status: "down", Detail: "not initialized"}
	}
	return api.Health{Status: "ok"}
}

func (p *Plugin) Put(ctx context.Context, key string, value []byte) error {
	return p.PutWithTTL(ctx, key, value, 0)
}

func (p *Plugin) PutWithTTL(ctx context.Context, key string, value []byte, ttl time.Duration) (err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "kv.Put")
		p.tracer.SetAttribute(ctx, "kv.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	if key == "" {
		return ErrEmptyKey
	}
	if ttl < 0 {
		return ErrNegativeTTL
	}
	storage := p.storageFor(ctx)

	sealed, err := p.seal(ctx, key, value)
	if err != nil {
		return err
	}
	// Quota compares stored bytes to stored bytes (sealed vs sealed).
	if err := p.checkQuota(ctx, storage, storageKey(key), len(sealed)); err != nil {
		return err
	}
	if err := storage.Put(ctx, api.Entry{Key: []byte(storageKey(key)), Value: sealed, TTL: ttl}); err != nil {
		return err
	}
	// The event reports the plaintext size (len(value), not len(sealed))
	// since that's the semantically meaningful quantity for observers —
	// ciphertext overhead (nonce/tag bytes) is an encryption implementation
	// detail, not content the caller cares about.
	if p.hasSubscribers(api.TopicKVPut) {
		p.publish(ctx, api.TopicKVPut, map[string]any{"key": key, "size": len(value)})
	}
	return nil
}

func (p *Plugin) Get(ctx context.Context, key string) (val []byte, found bool, err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "kv.Get")
		p.tracer.SetAttribute(ctx, "kv.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	if key == "" {
		return nil, false, ErrEmptyKey
	}
	// Prefer the string-keyed backend path: the generic one is forced to
	// convert key to []byte here and back to string inside the backend, two
	// allocations per read for pure type conversions.
	st := p.storageFor(ctx)
	var v []byte
	var hit bool
	if sk, isSK := st.(api.StringKeyedGetter); isSK {
		v, hit, err = sk.GetString(ctx, storageKey(key))
	} else {
		v, hit, err = st.Get(ctx, []byte(storageKey(key)))
	}
	if err != nil || !hit {
		return v, hit, err
	}
	plain, err := p.unseal(ctx, key, v)
	if err != nil {
		return nil, false, err
	}
	return plain, true, nil
}

// GetInto implements api.BufferKVService: Get reading into a caller-owned
// buffer, so a hot read loop reuses one allocation instead of making one
// value-sized slice per lookup. Falls back to Get + copy when the backend
// cannot decode into a buffer.
//
// On a miss (hit == false) buf is returned UNCHANGED, not cleared. That is
// deliberate: the caller must check hit, and clearing would cost a write on
// every absent-key probe. Do not read the returned slice when hit is false.
func (p *Plugin) GetInto(ctx context.Context, key string, buf []byte) ([]byte, bool, error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "kv.Get")
		p.tracer.SetAttribute(ctx, "kv.key", key)
		defer end()
	}

	if key == "" {
		return buf, false, ErrEmptyKey
	}
	st := p.storageFor(ctx)
	var v []byte
	var hit bool
	var err error
	keyBufp := keyBufPool.Get().(*[]byte)
	defer keyBufPool.Put(keyBufp)
	skey := storageKeyInto(key, *keyBufp)
	if bg, isBG := st.(api.BufferGetter); isBG {
		v, hit, err = bg.GetInto(ctx, skey, buf)
	} else if sk, isSK := st.(api.StringKeyedGetter); isSK {
		v, hit, err = sk.GetString(ctx, skey)
	} else {
		v, hit, err = st.Get(ctx, []byte(skey))
	}
	if err != nil || !hit {
		return buf[:0], hit, err
	}
	if p.crypto == nil {
		// Empty value must return an empty slice, not the caller's stale
		// buffer contents.
		return append(buf[:0], v...), true, nil
	}
	plain, err := p.crypto.Decrypt(ctx, v, kvAAD(ctx, key))
	if err != nil {
		return buf[:0], false, fmt.Errorf("kv: unsealing %q: %w", key, err)
	}
	// plain is freshly allocated by Decrypt, so copy it into the caller's
	// buffer rather than returning memory the caller cannot own.
	return append(buf[:0], plain...), true, nil
}

// seal encrypts value for storage under key (using the key itself as AAD,
// so a ciphertext can never be silently swapped onto a different key —
// same convention plugins/secret uses). A no-op when encryption isn't
// enabled (p.crypto == nil).
func (p *Plugin) seal(ctx context.Context, key string, value []byte) ([]byte, error) {
	if p.crypto == nil {
		return value, nil
	}
	sealed, err := p.crypto.Encrypt(ctx, value, kvAAD(ctx, key))
	if err != nil {
		return nil, fmt.Errorf("kv: sealing %q: %w", key, err)
	}
	return sealed, nil
}

// unseal is seal's inverse; also a no-op when encryption isn't enabled.
func (p *Plugin) unseal(ctx context.Context, key string, value []byte) ([]byte, error) {
	if p.crypto == nil {
		return value, nil
	}
	plain, err := p.crypto.Decrypt(ctx, value, kvAAD(ctx, key))
	if err != nil {
		return nil, fmt.Errorf("kv: unsealing %q: %w", key, err)
	}
	return plain, nil
}

// kvAAD binds ciphertext to tenant + key, so a sealed value cannot be
// swapped onto another key or another tenant's same-named key.
func kvAAD(ctx context.Context, key string) []byte {
	tenant, _ := api.TenantFromContext(ctx)
	return []byte("kv:" + tenant + "\x00" + key)
}

// checkQuota enforces the tenant's quota (if any) BEFORE a write is
// applied. A no-op when no tenancy service is registered, no tenant is in
// context, or the tenant has no quota set — this is the "isolation
// without quota enforcement" lighter-weight mode documented on
// api.TenantService. Known tradeoff: this calls tenancy.Usage, which
// scans the tenant's full key range — O(tenant size) per write. Correct
// and simple; a deployment with very large per-tenant keyspaces and tight
// write latency requirements would want an incrementally-maintained
// counter instead, a documented future optimization, not implemented
// here given this pass's scope.
func (p *Plugin) checkQuota(ctx context.Context, storage api.StorageBackend, key string, newValueLen int) error {
	if p.tenancy == nil {
		return nil
	}
	tenantID, ok := api.TenantFromContext(ctx)
	if !ok {
		return nil
	}
	quota, ok, err := p.tenancy.GetQuota(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("kv: checking quota for tenant %q: %w", tenantID, err)
	}
	if !ok || (quota.MaxKeys == 0 && quota.MaxBytes == 0) {
		return nil
	}

	existingVal, exists, err := storage.Get(ctx, []byte(key))
	if err != nil {
		return fmt.Errorf("kv: checking quota for tenant %q: %w", tenantID, err)
	}
	curKeys, curBytes, err := p.tenancy.Usage(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("kv: checking quota for tenant %q: %w", tenantID, err)
	}

	projectedKeys := curKeys
	projectedBytes := curBytes - int64(len(existingVal)) + int64(newValueLen)
	if !exists {
		projectedKeys++
		projectedBytes = curBytes + int64(newValueLen)
	}

	if quota.MaxKeys > 0 && projectedKeys > quota.MaxKeys {
		return fmt.Errorf("kv: tenant %q quota exceeded: max %d keys", tenantID, quota.MaxKeys)
	}
	if quota.MaxBytes > 0 && projectedBytes > quota.MaxBytes {
		return fmt.Errorf("kv: tenant %q quota exceeded: max %d bytes", tenantID, quota.MaxBytes)
	}
	return nil
}

func (p *Plugin) Delete(ctx context.Context, key string) (err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "kv.Delete")
		p.tracer.SetAttribute(ctx, "kv.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	if key == "" {
		return ErrEmptyKey
	}
	if err := p.storageFor(ctx).Delete(ctx, []byte(storageKey(key))); err != nil {
		return err
	}
	if p.hasSubscribers(api.TopicKVDelete) {
		p.publish(ctx, api.TopicKVDelete, map[string]any{"key": key})
	}
	return nil
}

func (p *Plugin) Exists(ctx context.Context, key string) (bool, error) {
	if key == "" {
		return false, ErrEmptyKey
	}
	// Existence only: no decrypt of the full value.
	_, ok, err := p.storageFor(ctx).Get(ctx, []byte(storageKey(key)))
	return ok, err
}

// Incr performs a read-modify-write increment. See incrMu doc comment for
// the concurrency-granularity tradeoff.
func (p *Plugin) Incr(ctx context.Context, key string, delta int64) (result int64, err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "kv.Incr")
		p.tracer.SetAttribute(ctx, "kv.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	if key == "" {
		return 0, ErrEmptyKey
	}
	p.incrMu.Lock()
	defer p.incrMu.Unlock()

	storage := p.storageFor(ctx)
	var cur int64
	var remainingTTL time.Duration
	var raw []byte
	var ok bool
	if eg, isEG := storage.(api.ExpiryGetter); isEG {
		var expiresAt int64
		var err error
		raw, ok, expiresAt, err = eg.GetWithExpiry(ctx, []byte(storageKey(key)))
		if err != nil {
			return 0, err
		}
		if ok && expiresAt != 0 {
			remainingTTL = time.Until(time.Unix(0, expiresAt))
			if remainingTTL <= 0 {
				ok = false // expired between read and write
				remainingTTL = 0
			}
		}
	} else {
		var err error
		raw, ok, err = storage.Get(ctx, []byte(storageKey(key)))
		if err != nil {
			return 0, err
		}
	}
	if ok {
		plain, err := p.unseal(ctx, key, raw)
		if err != nil {
			return 0, err
		}
		n, err := strconv.ParseInt(string(plain), 10, 64)
		if err != nil {
			return 0, errors.New("kv: existing value is not an integer, cannot Incr")
		}
		cur = n
	}
	// Overflow is an error (Redis), never a silent wrap.
	if (delta > 0 && cur > (1<<63-1)-delta) || (delta < 0 && cur < (-1<<63)-delta) {
		return 0, errors.New("kv: increment or decrement would overflow")
	}
	next := cur + delta
	encoded := strconv.FormatInt(next, 10)
	sealed, err := p.seal(ctx, key, []byte(encoded))
	if err != nil {
		return 0, err
	}
	if err := p.checkQuota(ctx, storage, storageKey(key), len(sealed)); err != nil {
		return 0, err
	}
	// Preserve the existing TTL (Redis INCR semantics).
	if err := storage.Put(ctx, api.Entry{Key: []byte(storageKey(key)), Value: sealed, TTL: remainingTTL}); err != nil {
		return 0, err
	}
	if p.hasSubscribers(api.TopicKVPut) {
		p.publish(ctx, api.TopicKVPut, map[string]any{"key": key, "size": len(encoded)})
	}
	return next, nil
}

// Batch implements api.KVBatcher: one crash-atomic backend Batch.
func (p *Plugin) Batch(ctx context.Context, ops []api.KVBatchOp) error {
	storage := p.storageFor(ctx)
	batch := make([]api.BatchOp, 0, len(ops))
	for _, op := range ops {
		if op.Key == "" {
			return ErrEmptyKey
		}
		if op.Delete {
			batch = append(batch, api.BatchOp{Delete: true, Entry: api.Entry{Key: []byte(storageKey(op.Key))}})
			continue
		}
		if op.TTL < 0 {
			return ErrNegativeTTL
		}
		sealed, err := p.seal(ctx, op.Key, op.Value)
		if err != nil {
			return err
		}
		if err := p.checkQuota(ctx, storage, storageKey(op.Key), len(sealed)); err != nil {
			return err
		}
		batch = append(batch, api.BatchOp{Entry: api.Entry{Key: []byte(storageKey(op.Key)), Value: sealed, TTL: op.TTL}})
	}
	if err := storage.Batch(ctx, batch); err != nil {
		return err
	}
	for _, op := range ops {
		topic := api.TopicKVPut
		if op.Delete {
			topic = api.TopicKVDelete
		}
		if p.hasSubscribers(topic) {
			p.publish(ctx, topic, map[string]any{"key": op.Key, "size": len(op.Value)})
		}
	}
	return nil
}

// Expire implements api.KVExpiryService (Redis EXPIRE).
func (p *Plugin) Expire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if key == "" {
		return false, ErrEmptyKey
	}
	if ttl <= 0 {
		return false, ErrNegativeTTL
	}
	p.incrMu.Lock()
	defer p.incrMu.Unlock()
	storage := p.storageFor(ctx)
	raw, ok, err := storage.Get(ctx, []byte(storageKey(key)))
	if err != nil || !ok {
		return ok, err
	}
	if err := storage.Put(ctx, api.Entry{Key: []byte(storageKey(key)), Value: raw, TTL: ttl}); err != nil {
		return false, err
	}
	return true, nil
}

// Persist implements api.KVExpiryService (Redis PERSIST).
func (p *Plugin) Persist(ctx context.Context, key string) (bool, error) {
	if key == "" {
		return false, ErrEmptyKey
	}
	p.incrMu.Lock()
	defer p.incrMu.Unlock()
	storage := p.storageFor(ctx)
	eg, isEG := storage.(api.ExpiryGetter)
	if !isEG {
		return false, errors.New("kv: backend does not expose expiry; Persist unsupported")
	}
	raw, ok, expiresAt, err := eg.GetWithExpiry(ctx, []byte(storageKey(key)))
	if err != nil || !ok || expiresAt == 0 {
		return false, err
	}
	if err := storage.Put(ctx, api.Entry{Key: []byte(storageKey(key)), Value: raw}); err != nil {
		return false, err
	}
	return true, nil
}

// TTL implements api.KVExpiryService (Redis TTL: -2 missing, -1 no expiry).
func (p *Plugin) TTL(ctx context.Context, key string) (time.Duration, error) {
	if key == "" {
		return 0, ErrEmptyKey
	}
	storage := p.storageFor(ctx)
	eg, isEG := storage.(api.ExpiryGetter)
	if !isEG {
		return 0, errors.New("kv: backend does not expose expiry; TTL unsupported")
	}
	_, ok, expiresAt, err := eg.GetWithExpiry(ctx, []byte(storageKey(key)))
	if err != nil {
		return 0, err
	}
	if !ok {
		return -2 * time.Second, nil
	}
	if expiresAt == 0 {
		return -1 * time.Second, nil
	}
	d := time.Until(time.Unix(0, expiresAt))
	if d < 0 {
		return -2 * time.Second, nil
	}
	return d, nil
}

// Keys returns every key matching pattern (Redis glob: * crosses "/").
// O(n) full scan of the kv namespace — tooling/small keyspaces; Scan is
// the paginated path. Empty pattern returns all keys (documented compat).
func (p *Plugin) Keys(ctx context.Context, pattern string) ([]string, error) {
	if pattern != "" {
		if _, err := path.Match(pattern, ""); err != nil {
			return nil, err // invalid pattern errors before scanning
		}
	}
	it, err := p.storageFor(ctx).Scan(ctx, []byte(kvNamespace))
	if err != nil {
		return nil, err
	}
	defer it.Close()

	var out []string
	for it.Next() {
		k := strings.TrimPrefix(string(it.Key()), kvNamespace)
		if pattern == "" || globMatch(pattern, k) {
			out = append(out, k)
		}
	}
	return out, it.Err()
}

// globMatch is Redis-style glob matching (* ? [class] [^class] \escape),
// where * and ? match any bytes including "/".
func globMatch(pattern, s string) bool {
	px, sx := 0, 0
	starP, starS := -1, -1
	for sx < len(s) {
		if px < len(pattern) {
			c := pattern[px]
			switch {
			case c == '*':
				starP, starS = px, sx
				px++
				continue
			case c == '?':
				px++
				sx++
				continue
			case c == '[':
				// Parse class; on malformed class treat '[' literally.
				end := px + 1
				neg := false
				if end < len(pattern) && (pattern[end] == '^' || pattern[end] == '!') {
					neg = true
					end++
				}
				matched := false
				start := end
				for end < len(pattern) && pattern[end] != ']' {
					if end+2 < len(pattern) && pattern[end+1] == '-' && pattern[end+2] != ']' {
						if s[sx] >= pattern[end] && s[sx] <= pattern[end+2] {
							matched = true
						}
						end += 3
					} else {
						if pattern[end] == s[sx] {
							matched = true
						}
						end++
					}
				}
				if end < len(pattern) && end > start {
					if matched != neg {
						px = end + 1
						sx++
						continue
					}
				} else if s[sx] == '[' {
					px++
					sx++
					continue
				}
			case c == '\\' && px+1 < len(pattern):
				if pattern[px+1] == s[sx] {
					px += 2
					sx++
					continue
				}
			default:
				if c == s[sx] {
					px++
					sx++
					continue
				}
			}
		}
		if starP >= 0 {
			px = starP + 1
			starS++
			sx = starS
			continue
		}
		return false
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

// Scan returns up to limit items with the given prefix, resuming after
// cursor (the last key seen in the previous page; empty starts at the
// beginning). nextCursor is empty when there are no more items.
func (p *Plugin) Scan(ctx context.Context, prefix string, limit int, cursor string) (items map[string][]byte, nextCursor string, err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "kv.Scan")
		p.tracer.SetAttribute(ctx, "kv.prefix", prefix)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	// When resuming from a cursor, ask the backend to start there directly
	// (api.RangedScanner) rather than re-resolving every key already
	// consumed. Without this, a paginated walk re-scans the whole prefix
	// once per page — O(n·pages) instead of O(n). Backends that don't
	// implement it fall back to skipping forward, which is why the resume
	// loop below is still required.
	var it api.Iterator
	resumed := cursor == ""
	// Ask the backend for one more key than the page holds: the loop below
	// consumes `limit` keys and then needs to SEE the next one to name it as
	// nextCursor. Without the extra key a full final page would look like the
	// end of the scan and silently drop the rest of the keyspace.
	want := 0
	if limit > 0 {
		want = limit + 1
	}
	scanPrefix := storageKey(prefix)
	scanCursor := ""
	if cursor != "" {
		scanCursor = storageKey(cursor)
	}
	if rs, ok := p.storageFor(ctx).(api.RangedScanner); ok && want > 0 {
		// Used even for the FIRST page (startKey empty): the limit applies to
		// every page, and bounding page one is what keeps a walk of n keys in
		// pages of p from ever materializing more than p+1 keys at a time.
		it, err = rs.ScanFrom(ctx, []byte(scanPrefix), []byte(scanCursor), want)
		switch {
		case err == nil:
			resumed = true // ScanFrom already positions us at the cursor
		case errors.Is(err, api.ErrRangeUnsupported):
			// A wrapper (e.g. tenantScope) whose own backend isn't
			// seekable: fall back to scanning and skipping forward.
			it = nil
		default:
			return nil, "", err
		}
	}
	if it == nil {
		it, err = p.storageFor(ctx).Scan(ctx, []byte(scanPrefix))
		if err != nil {
			return nil, "", err
		}
	}
	defer it.Close()

	items = make(map[string][]byte)
	count := 0

	for it.Next() {
		k := strings.TrimPrefix(string(it.Key()), kvNamespace)
		if !resumed {
			// Resume at the first key >= cursor: if the cursor key was
			// deleted between pages, the rest must not be dropped.
			if k < cursor {
				continue
			}
			// cursor names the next key to return (set as nextCursor by
			// the previous page right before it would have exceeded its
			// limit), not the last key already returned — so once found,
			// fall through and process it in this page instead of
			// skipping it.
			resumed = true
		}
		if limit > 0 && count >= limit {
			nextCursor = k
			break
		}
		v := make([]byte, len(it.Value()))
		copy(v, it.Value())
		plain, err := p.unseal(ctx, k, v)
		if err != nil {
			return nil, "", err
		}
		items[k] = plain
		count++
	}
	if err := it.Err(); err != nil {
		return nil, "", err
	}
	return items, nextCursor, nil
}

// ScanStream implements api.KVStreamScanner: the streaming counterpart to
// Scan — every entry under prefix is delivered to fn in key order with no
// map materialization. Values are unsealed exactly as Get/Scan return
// them and must be copied if retained past fn. Returning false from fn
// stops the walk cleanly.
func (p *Plugin) ScanStream(ctx context.Context, prefix string, fn func(key string, value []byte) (bool, error)) error {
	it, err := p.storageFor(ctx).Scan(ctx, []byte(storageKey(prefix)))
	if err != nil {
		return err
	}
	defer it.Close()

	for it.Next() {
		k := strings.TrimPrefix(string(it.Key()), kvNamespace)
		plain, err := p.unseal(ctx, k, it.Value())
		if err != nil {
			return err
		}
		keepGoing, err := fn(k, plain)
		if err != nil {
			return err
		}
		if !keepGoing {
			return nil
		}
	}
	return it.Err()
}

// ScanKeysStream implements the keys-only half of api.KVStreamScanner:
// values are never fetched, copied, or unsealed — the storage iterator's
// lazy value path is never touched. This is the right walk for index
// lookups, whose entries encode everything they carry in the key itself.
func (p *Plugin) ScanKeysStream(ctx context.Context, prefix string, fn func(key string) (bool, error)) error {
	it, err := p.storageFor(ctx).Scan(ctx, []byte(storageKey(prefix)))
	if err != nil {
		return err
	}
	defer it.Close()

	for it.Next() {
		keepGoing, err := fn(strings.TrimPrefix(string(it.Key()), kvNamespace))
		if err != nil {
			return err
		}
		if !keepGoing {
			return nil
		}
	}
	return it.Err()
}

// ScanKeysIter implements api.KVKeysIter: ScanKeysStream's callback gets
// the storage iterator's native []byte key instead of a converted string,
// so a caller that examines every key but retains a subset (range-index
// lookups) allocates only for the retained ones. The key slice is
// transient — valid only until the next callback — so anything retained
// must be copied. Values are never touched, exactly like ScanKeysStream.
func (p *Plugin) ScanKeysIter(ctx context.Context, prefix string, fn func(key []byte) (bool, error)) error {
	it, err := p.storageFor(ctx).Scan(ctx, []byte(storageKey(prefix)))
	if err != nil {
		return err
	}
	defer it.Close()

	for it.Next() {
		keepGoing, err := fn(it.Key()[len(kvNamespace):])
		if err != nil {
			return err
		}
		if !keepGoing {
			return nil
		}
	}
	return it.Err()
}

// ScanKeysIterFrom implements api.KVKeysIter's seek variant: entries whose
// key sorts strictly before startKey are never delivered. When the storage
// backend is an api.RangedScanner the skip happens INSIDE the backend
// (binary seek — a lower-bounded index walk no longer scans the skipped
// half of the bucket at all); otherwise it degrades to scanning from the
// start and comparing, which is always correct and merely costs what the
// non-seekable backend would have cost anyway. ErrRangeUnsupported from a
// wrapper (e.g. tenantScope over a plain backend) is treated the same way,
// the same fallback Plugin.Scan applies for its pagination.
func (p *Plugin) ScanKeysIterFrom(ctx context.Context, prefix, startKey string, fn func(key []byte) (bool, error)) error {
	seek := []byte(startKey)
	storageSeek := seek
	if len(seek) > 0 {
		storageSeek = []byte(storageKey(startKey))
	}
	st := p.storageFor(ctx)
	var it api.Iterator
	if rs, ok := st.(api.RangedScanner); ok {
		i, err := rs.ScanFrom(ctx, []byte(storageKey(prefix)), storageSeek, 0)
		switch {
		case err == nil:
			it = i
		case errors.Is(err, api.ErrRangeUnsupported):
			// A wrapper whose own backend isn't seekable — fall back to a
			// full scan and skip forward from startKey ourselves.
		default:
			return err
		}
	}
	if it == nil {
		i, err := st.Scan(ctx, []byte(storageKey(prefix)))
		if err != nil {
			return err
		}
		it = i
	}
	defer it.Close()

	for it.Next() {
		k := it.Key()[len(kvNamespace):]
		if len(seek) > 0 && bytes.Compare(k, seek) < 0 {
			continue // not-skipped-by-backend fallback path
		}
		keepGoing, err := fn(k)
		if err != nil {
			return err
		}
		if !keepGoing {
			return nil
		}
	}
	return it.Err()
}

func (p *Plugin) publish(ctx context.Context, topic string, payload any) {
	if p.events == nil {
		return
	}
	if m, ok := payload.(map[string]any); ok {
		tenant, _ := api.TenantFromContext(ctx)
		m["tenant"] = tenant
	}
	p.events.Publish(ctx, api.Event{Topic: topic, Source: p.Name(), Payload: payload})
}

// hasSubscribers reports whether anyone is listening for topic on the
// event bus. Producers call it BEFORE building a payload so a mutation
// path with no compliance/notifications/replication observers pays
// nothing for the event machinery (the bus itself may not expose the
// capability — then this optimistically returns true and behaves exactly
// as before).
func (p *Plugin) hasSubscribers(topic string) bool {
	if p.events == nil {
		return false
	}
	if hs, ok := p.events.(interface{ HasSubscribers(string) bool }); ok {
		return hs.HasSubscribers(topic)
	}
	return true
}

// watchHandle implements api.WatchHandle for a single Watch subscription.
type watchHandle struct {
	closeOnce func()
}

func (h *watchHandle) Close() { h.closeOnce() }

// Watch implements api.Watchable: it subscribes to this plugin's own
// TopicKVPut/TopicKVDelete publications (the same ones every Put/Delete
// already emits) and forwards only the events whose key has the given
// prefix, as api.ChangeEvent, until ctx is cancelled or the returned
// WatchHandle is closed. ActiveWatches (test-only, see kv_test.go) lets
// tests assert Close doesn't leak the subscription or the channel.
func (p *Plugin) Watch(ctx context.Context, prefix string) (<-chan api.ChangeEvent, api.WatchHandle, error) {
	if p.events == nil {
		return nil, nil, errors.New("kv: no event bus available to watch")
	}
	watchTenant, _ := api.TenantFromContext(ctx)
	out := make(chan api.ChangeEvent, 16)
	var closeOnce sync.Once
	var mu sync.RWMutex
	closed := false

	deliver := func(ctx context.Context, ev api.Event) {
		m, _ := ev.Payload.(map[string]any)
		key, _ := m["key"].(string)
		tenant, _ := m["tenant"].(string)
		if tenant != watchTenant {
			return // tenant isolation: never deliver other tenants' keys
		}
		if !strings.HasPrefix(key, prefix) {
			return
		}
		ce := api.ChangeEvent{Topic: ev.Topic, Key: key, Deleted: ev.Topic == api.TopicKVDelete}
		mu.RLock()
		defer mu.RUnlock()
		if closed {
			return
		}
		// Non-blocking: a slow watcher must not stall publishers (the
		// bus is synchronous). Drops are counted, not silent.
		select {
		case out <- ce:
		default:
			p.watchDropped.Add(1)
		}
	}

	putSub := p.events.Subscribe(api.TopicKVPut, deliver)
	delSub := p.events.Subscribe(api.TopicKVDelete, deliver)

	p.watchMu.Lock()
	p.activeWatches++
	p.watchMu.Unlock()

	closeFn := func() {
		closeOnce.Do(func() {
			putSub.Unsubscribe()
			delSub.Unsubscribe()
			mu.Lock()
			closed = true
			close(out)
			mu.Unlock()
			p.watchMu.Lock()
			p.activeWatches--
			p.watchMu.Unlock()
		})
	}

	go func() {
		<-ctx.Done()
		closeFn()
	}()

	return out, &watchHandle{closeOnce: closeFn}, nil
}

// WatchDropped reports events dropped because a watcher was too slow.
func (p *Plugin) WatchDropped() int64 { return p.watchDropped.Load() }

// ActiveWatches reports the number of currently-open Watch subscriptions.
// Exported for tests only (both in-package and, since it's a plain
// method on an exported type, from other packages that want to assert on
// it without needing to import internals).
func (p *Plugin) ActiveWatches() int {
	p.watchMu.Lock()
	defer p.watchMu.Unlock()
	return p.activeWatches
}

var (
	_ api.Plugin          = (*Plugin)(nil)
	_ api.KVService       = (*Plugin)(nil)
	_ api.Watchable       = (*Plugin)(nil)
	_ api.KVBatcher       = (*Plugin)(nil)
	_ api.KVExpiryService = (*Plugin)(nil)
)
