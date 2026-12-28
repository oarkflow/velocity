// Package backup implements Velocity v2's backup/restore plugin, closing
// a gap found when auditing v2 against v1: v1's backup.go/backup_security.go
// had HMAC-signed Backup/Restore/Export/Import with tamper rejection, and
// v2 initially shipped with none of that. See format.go for the on-wire
// stream format and its HMAC-signing scheme.
package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Plugin registers "backup" (api.BackupService) atop a StorageBackend
// looked up from the registry. It uses its own HMAC key (config
// "hmac_key"), independent of the crypto plugin, so a backup taken today
// stays restorable even if the crypto plugin's configuration changes
// later — a backup's integrity key and the data's encryption key are
// different concerns.
type Plugin struct {
	storageDep string

	storage api.StorageBackend
	hmacKey []byte
	log     api.Logger

	mu     sync.RWMutex
	health api.Health
}

// NewPlugin constructs the plugin. storageDep names the plugin whose
// Dependencies()-graph position this plugin must boot after; storageDep
// empty defaults to "storage-lsm". The actual StorageBackend is always
// looked up via the fixed service name "storage", regardless of which
// concrete plugin provides it.
func NewPlugin(storageDep string) *Plugin {
	if storageDep == "" {
		storageDep = "storage-lsm"
	}
	return &Plugin{
		storageDep: storageDep,
		health:     api.Health{Status: "down", Detail: "not started"},
	}
}

func (p *Plugin) Name() string           { return "backup" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return []string{p.storageDep} }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	p.log = k.Logger()
	cfg := k.Config().Scoped(p.Name())

	storageSvc, ok := k.Registry().Lookup("storage")
	if !ok {
		return fmt.Errorf("backup: no \"storage\" service registered")
	}
	storage, ok := storageSvc.(api.StorageBackend)
	if !ok {
		return fmt.Errorf("backup: service %q does not implement api.StorageBackend", "storage")
	}
	p.storage = storage

	// Persistent key required: configured secret, key file, explicitly
	// persisted-in-storage key, or explicitly-allowed ephemeral. Never a
	// silent ephemeral key (backups unrestorable after restart).
	keyStr := cfg.String("hmac_key", "")
	if keyStr == "" {
		keyStr = cfg.String("backup_key", "")
	}
	keyFile := cfg.String("hmac_key_file", "")
	if keyFile == "" {
		keyFile = cfg.String("key_file", "")
	}
	switch {
	case keyFile != "":
		// Load-or-create, same stable-key pattern as crypto/auth-jwt:
		// first boot generates a 0600 key file, later boots reuse it,
		// so backups stay restorable across restarts and the shipped
		// example manifest boots without manual key provisioning.
		key, err := loadOrCreateKeyFile(keyFile)
		if err != nil {
			return fmt.Errorf("backup: key file: %w", err)
		}
		p.hmacKey = key
	case keyStr != "":
		// hex-encoded keys (64 hex chars = 32 bytes) are decoded; other
		// strings are used raw. Minimum length enforced either way.
		if decoded, err := hex.DecodeString(keyStr); err == nil && len(decoded) >= 16 && len(keyStr)%2 == 0 {
			p.hmacKey = decoded
		} else {
			p.hmacKey = []byte(keyStr)
		}
	case cfg.Bool("allow_persisted_key", false):
		key, err := p.loadOrCreatePersistedKey(ctx)
		if err != nil {
			return err
		}
		p.hmacKey = key
		if p.log != nil {
			p.log.Warn("backup: using key persisted in the storage backend itself (allow_persisted_key) — anyone with DB access can decrypt backups; configure hmac_key/key_file for real deployments")
		}
	case cfg.Bool("allow_ephemeral_key", false) || cfg.Bool("ephemeral_key", false):
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		p.hmacKey = key
		if p.log != nil {
			p.log.Warn("backup: ephemeral key explicitly allowed — backups cannot be restored after restart")
		}
	default:
		return fmt.Errorf("backup: no persistent key configured: set hmac_key (min 16 bytes), hmac_key_file, or allow_persisted_key=true")
	}
	if len(p.hmacKey) < 16 {
		return fmt.Errorf("backup: key too short (%d bytes, minimum 16)", len(p.hmacKey))
	}

	if err := k.Registry().Provide("backup", p); err != nil {
		return err
	}
	p.setHealth("ok", "ready")
	return nil
}

func (p *Plugin) Start(ctx context.Context) error { return nil }
func (p *Plugin) Stop(ctx context.Context) error  { return nil }

func (p *Plugin) Health() api.Health {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.health
}

func (p *Plugin) setHealth(status, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.health = api.Health{Status: status, Detail: detail}
}

var _ api.Plugin = (*Plugin)(nil)
var _ api.BackupService = (*Plugin)(nil)

const persistedKeyKey = "backup/persisted-key"

func (p *Plugin) loadOrCreatePersistedKey(ctx context.Context) ([]byte, error) {
	if v, ok, err := p.storage.Get(ctx, []byte(persistedKeyKey)); err != nil {
		return nil, err
	} else if ok && len(v) >= 16 {
		return v, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := p.storage.Put(ctx, api.Entry{Key: []byte(persistedKeyKey), Value: key}); err != nil {
		return nil, err
	}
	return key, nil
}

func scopeFor(ctx context.Context, prefix []byte) []byte {
	if tenant, ok := api.TenantFromContext(ctx); ok && tenant != "" {
		return append([]byte("tenant/"+tenant+"/"), prefix...)
	}
	return prefix
}

// Backup writes every key in scope (tenant-qualified when ctx has one).
func (p *Plugin) Backup(ctx context.Context, w io.Writer) error {
	return p.export(ctx, w, nil)
}

func (p *Plugin) Export(ctx context.Context, w io.Writer, prefix string) error {
	return p.export(ctx, w, []byte(prefix))
}

func (p *Plugin) export(ctx context.Context, w io.Writer, prefix []byte) error {
	scope := scopeFor(ctx, prefix)
	it, err := p.storage.Scan(ctx, scope)
	if err != nil {
		return fmt.Errorf("backup: scan: %w", err)
	}
	defer it.Close()
	var recs []record
	for it.Next() {
		k := append([]byte(nil), it.Key()...)
		if string(k) == persistedKeyKey {
			continue // never export the persisted key itself
		}
		v := append([]byte(nil), it.Value()...)
		rec := record{key: k, value: v}
		if ei, ok := it.(api.ExpiryIterator); ok {
			rec.expiresAt = ei.ExpiresAt()
		}
		recs = append(recs, rec)
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("backup: iterate: %w", err)
	}
	if err := encode(w, p.hmacKey, scope, recs); err != nil {
		return fmt.Errorf("backup: encode: %w", err)
	}
	return nil
}

// Restore atomically replaces the scoped keyspace: decode+verify fully,
// enforce scope/tenant, then ONE Batch (deletes of existing scoped keys
// + puts). A failure anywhere before the Batch leaves the DB untouched;
// the Batch itself is crash-atomic on owned backends. No clear-then-apply.
func (p *Plugin) Restore(ctx context.Context, r io.Reader) error {
	scope, recs, err := decode(r, p.hmacKey)
	if err != nil {
		return err
	}
	if err := p.checkScope(ctx, scope, recs); err != nil {
		return err
	}
	// Existing scoped keys to delete in the same batch.
	it, err := p.storage.Scan(ctx, scope)
	if err != nil {
		return err
	}
	var ops []api.BatchOp
	keep := map[string]bool{}
	for _, rec := range recs {
		keep[string(rec.key)] = true
	}
	for it.Next() {
		k := append([]byte(nil), it.Key()...)
		if string(k) == persistedKeyKey {
			continue
		}
		if !keep[string(k)] {
			ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: k}})
		}
	}
	if err := it.Err(); err != nil {
		it.Close()
		return err
	}
	it.Close()
	ops = append(ops, putOps(recs)...)
	if len(ops) == 0 {
		return nil
	}
	return p.storage.Batch(ctx, ops)
}

// Import applies records on top, enforcing the authenticated scope and
// the caller's tenant: a partial export cannot overwrite keys outside
// its prefix, and a tenant cannot import another tenant's records.
func (p *Plugin) Import(ctx context.Context, r io.Reader) error {
	scope, recs, err := decode(r, p.hmacKey)
	if err != nil {
		return err
	}
	if err := p.checkScope(ctx, scope, recs); err != nil {
		return err
	}
	ops := putOps(recs)
	if len(ops) == 0 {
		return nil
	}
	return p.storage.Batch(ctx, ops)
}

func (p *Plugin) checkScope(ctx context.Context, scope []byte, recs []record) error {
	if tenant, ok := api.TenantFromContext(ctx); ok && tenant != "" {
		want := []byte("tenant/" + tenant + "/")
		if !bytes.HasPrefix(scope, want) {
			return fmt.Errorf("backup: stream scope %q is outside tenant %q", scope, tenant)
		}
	}
	for _, rec := range recs {
		if !bytes.HasPrefix(rec.key, scope) {
			return fmt.Errorf("backup: record key %q outside stream scope %q", rec.key, scope)
		}
		if string(rec.key) == persistedKeyKey {
			return fmt.Errorf("backup: stream contains reserved key")
		}
	}
	return nil
}

func putOps(recs []record) []api.BatchOp {
	now := time.Now()
	ops := make([]api.BatchOp, 0, len(recs))
	for _, rec := range recs {
		entry := api.Entry{Key: rec.key, Value: rec.value}
		if rec.expiresAt > 0 {
			remaining := time.Unix(0, rec.expiresAt).Sub(now)
			if remaining <= 0 {
				// Already expired: delete rather than resurrect immortal.
				ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: rec.key}})
				continue
			}
			entry.TTL = remaining
		}
		ops = append(ops, api.BatchOp{Entry: entry})
	}
	return ops
}

// loadOrCreateKeyFile reads a hex (or raw >=16B) key from path, or
// generates a fresh 32-byte key and persists it 0600 (parent dir
// 0700, file+dir fsynced) when the file does not exist yet.
func loadOrCreateKeyFile(path string) ([]byte, error) {
	parse := func(s string) ([]byte, error) {
		if decoded, err := hex.DecodeString(s); err == nil && len(decoded) >= 16 && len(s)%2 == 0 {
			return decoded, nil
		}
		if len(s) >= 16 {
			return []byte(s), nil
		}
		return nil, fmt.Errorf("key file %s: key too short (minimum 16 bytes)", path)
	}
	if b, err := os.ReadFile(path); err == nil {
		return parse(strings.TrimSpace(string(b)))
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, rerr
			}
			return parse(strings.TrimSpace(string(b)))
		}
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return key, nil
}
