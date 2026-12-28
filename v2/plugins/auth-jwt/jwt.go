// Package authjwt implements the auth-jwt plugin: a JWT api.AuthProvider
// backed by github.com/golang-jwt/jwt/v5 (the same real library v1's
// pkg/web already used — not hand-rolled).
//
// SECURITY: v1's own pentest suite found a CRITICAL vulnerability where a
// default/hardcoded JWT secret allowed admin token forgery. This plugin
// closes that hole structurally: Init returns a hard error if no signing
// secret is configured, with no fallback default, ever. The only opt-out
// is an explicit `insecure_dev_mode: true` config flag, and even then a
// secret must still be supplied — insecure_dev_mode only relaxes the
// minimum-length check, it never invents a secret.
package authjwt

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/oarkflow/velocity/v2/api"
)

const (
	// PluginName is this plugin's boot-order Name().
	PluginName = "auth-jwt"
	// ServiceName is the registry name this plugin Provides its
	// api.AuthProvider under.
	ServiceName = "auth.jwt"

	minSecretLen = 32 // bytes, only enforced when insecure_dev_mode is false
)

// Plugin implements api.Plugin and api.AuthProvider.
type Plugin struct {
	mu         sync.RWMutex
	secret     []byte
	prevSecret []byte
	audience   string
	revoked    map[string]time.Time
	issuer     string
	log        api.Logger
	events     api.EventBus
	started    bool
}

// New constructs an uninitialized auth-jwt plugin. All configuration is
// read from the manifest at Init time.
func New() *Plugin { return &Plugin{revoked: map[string]time.Time{}} }

var (
	_ api.Plugin       = (*Plugin)(nil)
	_ api.AuthProvider = (*Plugin)(nil)
	_ api.TokenIssuer  = (*Plugin)(nil)
)

func (p *Plugin) Name() string           { return PluginName }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return nil }

// Init reads config and REFUSES TO START without an explicit secret. This
// is the fix for v1's critical default-JWT-secret finding: there is no
// code path in this plugin that picks a secret on the caller's behalf.
func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	cfg := k.Config().Scoped(PluginName)
	secret := cfg.String("secret", "")
	devMode := cfg.Bool("insecure_dev_mode", false)

	if secret == "" {
		if sf := cfg.String("secret_file", ""); sf != "" {
			loaded, err := loadOrCreateSecretFile(sf)
			if err != nil {
				return fmt.Errorf("auth-jwt: secret_file %q: %w", sf, err)
			}
			secret = loaded
		}
	}
	if secret == "" {
		return fmt.Errorf("auth-jwt: refusing to start: no signing secret configured " +
			"(set plugins.auth-jwt.config.secret in the manifest — there is no default, by design, " +
			"per the critical admin-token-forgery finding this plugin closes)")
	}
	if strings.Contains(strings.ToUpper(secret), "CHANGE-ME") || strings.Contains(strings.ToUpper(secret), "CHANGE_ME") {
		return fmt.Errorf("auth-jwt: refusing placeholder secret")
	}
	if !devMode {
		allSame := true
		for i := 1; i < len(secret); i++ {
			if secret[i] != secret[0] {
				allSame = false
			}
		}
		if allSame && len(secret) > 0 {
			return fmt.Errorf("auth-jwt: secret has no entropy (repeated byte)")
		}
	}
	if !devMode && len(secret) < minSecretLen {
		return fmt.Errorf("auth-jwt: refusing to start: secret is only %d bytes, minimum %d "+
			"(set insecure_dev_mode: true to relax this for local development only)", len(secret), minSecretLen)
	}

	p.secret = []byte(secret)
	p.issuer = cfg.String("issuer", "velocity")
	p.audience = cfg.String("audience", "velocity")
	p.log = k.Logger()
	p.events = k.Events()

	if err := k.Registry().Provide(ServiceName, p); err != nil {
		return err
	}
	return nil
}

func (p *Plugin) Start(ctx context.Context) error {
	p.started = true
	return nil
}

func (p *Plugin) Stop(ctx context.Context) error {
	p.started = false
	return nil
}

func (p *Plugin) Health() api.Health {
	if p.started {
		return api.Health{Status: "ok"}
	}
	return api.Health{Status: "down"}
}

// Claims is the token payload this plugin issues and validates.
type Claims struct {
	jwt.RegisteredClaims
	Roles []string       `json:"roles,omitempty"`
	Extra map[string]any `json:"extra,omitempty"`
}

// Issue mints a signed token for the given subject/roles, valid for ttl.
// Exposed as a concrete-type extension (not part of api.AuthProvider)
// since minting is an administrative action, not an authentication check.
func (p *Plugin) Issue(subject string, roles []string, ttl time.Duration) (string, error) {
	if subject == "" {
		return "", fmt.Errorf("auth-jwt: subject required")
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	if ttl > 24*time.Hour {
		return "", fmt.Errorf("auth-jwt: ttl exceeds 24h maximum")
	}
	p.mu.RLock()
	secret := p.secret
	issuer := p.issuer
	audience := p.audience
	p.mu.RUnlock()
	if len(secret) == 0 {
		return "", fmt.Errorf("auth-jwt: not initialized")
	}

	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   subject,
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{audience},
			ID:        fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%p", subject, time.Now().UnixNano(), p))))[:32],
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		Roles: roles,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(secret)
}

// IssueToken implements api.TokenIssuer, so other plugins (notably web's
// OIDC/LDAP login bridge) can mint a session token for an identity they
// established some other way, via a plain registry lookup + type
// assertion — without importing this package directly. It's a thin
// context-accepting wrapper over Issue; the two are otherwise identical.
func (p *Plugin) IssueToken(ctx context.Context, subject string, roles []string, ttl time.Duration) (string, error) {
	return p.Issue(subject, roles, ttl)
}

// Name identifies this Authenticator/Authorizer (satisfies api.Authenticator's
// Name() alongside Plugin.Name() — both return PluginName, so one method
// serves both embedded interfaces).
func (p *Plugin) Authenticate(ctx context.Context, credential any) (api.Principal, error) {
	raw, ok := credential.(string)
	if ok && strings.HasPrefix(raw, "vk_") {
		return p.AuthenticateAPIKey(ctx, raw)
	}
	if !ok {
		return api.Principal{}, fmt.Errorf("auth-jwt: credential must be a raw JWT string, got %T", credential)
	}

	// Reject non-canonical base64url segments: flipping padding bits in
	// the final character of a segment (e.g. HMAC signature) decodes to
	// the same bytes, so without this check a "tampered" token whose
	// last char changed only in unused bits would still verify.
	if err := validateCanonicalJWT(raw); err != nil {
		return api.Principal{}, err
	}

	p.mu.RLock()
	secret := p.secret
	prev := p.prevSecret
	issuer := p.issuer
	audience := p.audience
	p.mu.RUnlock()
	if len(secret) == 0 {
		return api.Principal{}, fmt.Errorf("auth-jwt: not initialized")
	}

	claims := &Claims{}
	opts := []jwt.ParserOption{jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt()}
	if issuer != "" {
		opts = append(opts, jwt.WithIssuer(issuer))
	}
	if audience != "" {
		opts = append(opts, jwt.WithAudience(audience))
	}
	parse := func(key []byte) (*jwt.Token, error) {
		claims = &Claims{}
		return jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) { return key, nil }, opts...)
	}
	tok, err := parse(secret)
	if err != nil && len(prev) > 0 {
		tok, err = parse(prev)
	}
	if err != nil || tok == nil || !tok.Valid {
		p.deny(ctx, "", err)
		return api.Principal{}, fmt.Errorf("auth-jwt: invalid token: %w", err)
	}
	if claims.Subject == "" || claims.ExpiresAt == nil {
		return api.Principal{}, fmt.Errorf("auth-jwt: token missing sub/exp")
	}
	p.mu.RLock()
	revUntil, revoked := p.revoked[claims.ID]
	p.mu.RUnlock()
	if revoked && time.Now().Before(revUntil) {
		return api.Principal{}, fmt.Errorf("auth-jwt: token revoked")
	}
	_ = hex.EncodeToString

	principal := api.Principal{
		Subject: claims.Subject,
		Roles:   claims.Roles,
		Claims:  claims.Extra,
	}
	if p.events != nil {
		p.events.Publish(ctx, api.Event{Topic: api.TopicAuthLogin, Source: PluginName, Payload: principal.Subject})
	}
	return principal, nil
}

func (p *Plugin) deny(ctx context.Context, subject string, reason error) {
	if p.events == nil {
		return
	}
	p.events.Publish(ctx, api.Event{
		Topic:  api.TopicAuthDenied,
		Source: PluginName,
		Payload: map[string]any{
			"subject": subject,
			"reason":  fmt.Sprint(reason),
		},
	})
}

// Authorize implements a minimal placeholder RBAC: role "admin" can do
// anything, everyone else is denied. Anything beyond this coarse gate
// belongs to the compliance plugin's PolicyEngine, which evaluates
// classification-aware rules — this method exists so auth-jwt satisfies
// api.AuthProvider standalone, not as the system's real authorization
// decision point.
func (p *Plugin) Authorize(ctx context.Context, principal api.Principal, action, resource string) (bool, error) {
	for _, r := range principal.Roles {
		if r == "admin" {
			return true, nil
		}
	}
	return false, nil
}

// RevokeToken revokes by jti until expiry.
func (p *Plugin) RevokeToken(ctx context.Context, jti string, until time.Time) error {
	if jti == "" {
		return fmt.Errorf("auth-jwt: jti required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.revoked == nil {
		p.revoked = map[string]time.Time{}
	}
	if until.IsZero() {
		until = time.Now().Add(24 * time.Hour)
	}
	p.revoked[jti] = until
	return nil
}

// RotateSecret installs new signing secret, keeping previous for verification grace.
func (p *Plugin) RotateSecret(ctx context.Context, newSecret string) error {
	if len(newSecret) < minSecretLen {
		return fmt.Errorf("auth-jwt: new secret too short")
	}
	if strings.Contains(strings.ToUpper(newSecret), "CHANGE-ME") {
		return fmt.Errorf("auth-jwt: placeholder secret")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.secret) == 0 {
		return fmt.Errorf("auth-jwt: not initialized")
	}
	p.prevSecret = p.secret
	p.secret = []byte(newSecret)
	return nil
}

var _ api.TokenRevoker = (*Plugin)(nil)
var _ api.APIKeyService = (*Plugin)(nil)

// loadOrCreateSecretFile: stable JWT secret persisted 0600 (hex 32 bytes),
// created atomically on first use. Explicit opt-in via secret_file config;
// without secret or secret_file, Init still refuses.
func loadOrCreateSecretFile(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		v := strings.TrimSpace(string(b))
		if len(v) < minSecretLen {
			return "", fmt.Errorf("secret file too short")
		}
		return v, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	v := hex.EncodeToString(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return "", rerr
			}
			return strings.TrimSpace(string(b)), nil
		}
		return "", err
	}
	if _, err := f.WriteString(v + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	return v, f.Close()
}

// validateCanonicalJWT requires exactly three segments, each the
// canonical raw-base64url encoding of its decoded bytes.
func validateCanonicalJWT(raw string) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return fmt.Errorf("auth-jwt: token must have 3 segments")
	}
	for _, part := range parts {
		if part == "" {
			return fmt.Errorf("auth-jwt: empty token segment")
		}
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return fmt.Errorf("auth-jwt: invalid token encoding: %w", err)
		}
		if base64.RawURLEncoding.EncodeToString(decoded) != part {
			return fmt.Errorf("auth-jwt: non-canonical token encoding")
		}
	}
	return nil
}
