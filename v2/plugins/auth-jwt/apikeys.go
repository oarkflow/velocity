package authjwt

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// API keys: presented as vk_<id>.<secret>; only sha256(secret) stored.
type apiKeyRecord struct {
	subject string
	scopes  []string
	hash    [32]byte
	expires time.Time
	revoked bool
}

var apiKeysMu sync.Mutex
var apiKeys = map[string]*apiKeyRecord{}

func (p *Plugin) CreateAPIKey(ctx context.Context, subject string, scopes []string, ttl time.Duration) (string, string, error) {
	p.mu.RLock()
	inited := len(p.secret) > 0
	p.mu.RUnlock()
	if !inited {
		return "", "", fmt.Errorf("auth-jwt: not initialized")
	}
	if subject == "" {
		return "", "", fmt.Errorf("auth-jwt: subject required")
	}
	if ttl <= 0 {
		ttl = 90 * 24 * time.Hour
	}
	if ttl > 365*24*time.Hour {
		return "", "", fmt.Errorf("auth-jwt: api key ttl exceeds 1y")
	}
	idb := make([]byte, 8)
	secb := make([]byte, 32)
	if _, err := rand.Read(idb); err != nil {
		return "", "", err
	}
	if _, err := rand.Read(secb); err != nil {
		return "", "", err
	}
	id := hex.EncodeToString(idb)
	secret := hex.EncodeToString(secb)
	apiKeysMu.Lock()
	defer apiKeysMu.Unlock()
	apiKeys[id] = &apiKeyRecord{subject: subject, scopes: append([]string(nil), scopes...), hash: sha256.Sum256([]byte(secret)), expires: time.Now().Add(ttl)}
	return id, "vk_" + id + "." + secret, nil
}
func (p *Plugin) AuthenticateAPIKey(ctx context.Context, presented string) (api.Principal, error) {
	rest := strings.TrimPrefix(presented, "vk_")
	id, secret, ok := strings.Cut(rest, ".")
	if !ok || id == "" || secret == "" {
		return api.Principal{}, fmt.Errorf("auth-jwt: malformed api key")
	}
	apiKeysMu.Lock()
	rec, ok := apiKeys[id]
	apiKeysMu.Unlock()
	if !ok || rec.revoked || time.Now().After(rec.expires) {
		return api.Principal{}, fmt.Errorf("auth-jwt: invalid api key")
	}
	h := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(h[:], rec.hash[:]) != 1 {
		return api.Principal{}, fmt.Errorf("auth-jwt: invalid api key")
	}
	return api.Principal{Subject: rec.subject, Roles: append([]string(nil), rec.scopes...), Claims: map[string]any{"api_key_id": id, "scopes": rec.scopes}}, nil
}
func (p *Plugin) RevokeAPIKey(ctx context.Context, id string) error {
	apiKeysMu.Lock()
	defer apiKeysMu.Unlock()
	rec, ok := apiKeys[id]
	if !ok {
		return fmt.Errorf("auth-jwt: api key not found")
	}
	rec.revoked = true
	return nil
}
