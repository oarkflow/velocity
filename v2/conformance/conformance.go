// Package conformance is the plugin conformance kit (Phase E): a
// plugin must pass lifecycle, config-schema, capability-declaration,
// and shutdown checks to be listed. Usage:
//
//	func TestConformance(t *testing.T) {
//		conformance.RunPluginTests(t, func() api.Plugin { return myplugin.New() })
//	}
//
// The kit boots the plugin against a fake kernel (in-memory registry,
// empty config, discard logger/events). Plugins with hard dependencies
// should pass WithService to pre-register fakes for them.
package conformance

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// ConfigSchemaPlugin is implemented by plugins declaring config keys.
type ConfigSchemaPlugin interface {
	ConfigSchema() map[string]any
}

// CapabilityPlugin is implemented by plugins declaring capabilities.
type CapabilityPlugin interface {
	Capabilities() []string
}

type options struct {
	services map[string]any
	config   map[string]any
}

type Option func(*options)

// WithService pre-registers a fake service (e.g. "kv", "operation").
func WithService(name string, svc any) Option {
	return func(o *options) { o.services[name] = svc }
}

// WithConfig sets the plugin's scoped config map.
func WithConfig(cfg map[string]any) Option {
	return func(o *options) { o.config = cfg }
}

func RunPluginTests(t *testing.T, factory func() api.Plugin, opts ...Option) {
	t.Helper()
	o := &options{services: map[string]any{}}
	for _, fn := range opts {
		fn(o)
	}

	t.Run("identity", func(t *testing.T) {
		p := factory()
		if p.Name() == "" {
			t.Fatal("plugin Name() is empty")
		}
		if p.Version() == "" {
			t.Fatal("plugin Version() is empty")
		}
		for _, dep := range p.Dependencies() {
			if dep == p.Name() {
				t.Fatalf("plugin depends on itself")
			}
			if dep == "" {
				t.Fatal("empty dependency name")
			}
		}
	})

	t.Run("config-schema", func(t *testing.T) {
		p := factory()
		cs, ok := p.(ConfigSchemaPlugin)
		if !ok {
			t.Fatal("plugin does not implement ConfigSchema() map[string]any — " +
				"declare accepted config keys (empty map if none)")
		}
		for key, typ := range cs.ConfigSchema() {
			if key == "" {
				t.Fatal("empty config key in schema")
			}
			switch typ {
			case "string", "int", "float", "bool", "duration", "[]string", "map":
			default:
				t.Fatalf("config key %q has unknown schema type %v", key, typ)
			}
		}
	})

	t.Run("capabilities", func(t *testing.T) {
		p := factory()
		cp, ok := p.(CapabilityPlugin)
		if !ok {
			t.Fatal("plugin does not implement Capabilities() []string — " +
				"declare requested capabilities (empty slice if none)")
		}
		seen := map[string]bool{}
		for _, c := range cp.Capabilities() {
			if c == "" {
				t.Fatal("empty capability name")
			}
			if seen[c] {
				t.Fatalf("duplicate capability %q", c)
			}
			seen[c] = true
		}
	})

	t.Run("lifecycle", func(t *testing.T) {
		p := factory()
		k := newFakeKernel(o)
		ctx := context.Background()
		if err := p.Init(ctx, k); err != nil {
			t.Fatalf("Init: %v (pre-register dependency fakes with WithService)", err)
		}
		if err := p.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if h := p.Health(); h.Status != "ok" && h.Status != "degraded" {
			t.Fatalf("Health after Start = %q, want ok|degraded", h.Status)
		}
		stopWithTimeout(t, p)
		// Stop must be idempotent.
		stopWithTimeout(t, p)
	})
}

func stopWithTimeout(t *testing.T, p api.Plugin) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.Stop(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return within 10s (shutdown hang)")
	}
}

// --- fake kernel ---

type fakeKernel struct {
	reg *fakeRegistry
	cfg *fakeConfig
}

func newFakeKernel(o *options) *fakeKernel {
	reg := &fakeRegistry{services: map[string]any{}}
	for name, svc := range o.services {
		reg.services[name] = svc
	}
	return &fakeKernel{reg: reg, cfg: &fakeConfig{data: o.config}}
}
func (k *fakeKernel) Registry() api.Registry     { return k.reg }
func (k *fakeKernel) Events() api.EventBus       { return fakeBus{} }
func (k *fakeKernel) Config() api.ConfigProvider { return k.cfg }
func (k *fakeKernel) Logger() api.Logger         { return fakeLogger{} }

type fakeRegistry struct {
	mu       sync.Mutex
	services map[string]any
}

func (r *fakeRegistry) Provide(name string, svc any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.services[name]; dup {
		return fmt.Errorf("service %q already provided", name)
	}
	r.services[name] = svc
	return nil
}
func (r *fakeRegistry) Lookup(name string) (any, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	svc, ok := r.services[name]
	return svc, ok
}
func (r *fakeRegistry) MustLookup(name string) any {
	svc, ok := r.Lookup(name)
	if !ok {
		panic("service not registered: " + name)
	}
	return svc
}

type fakeConfig struct{ data map[string]any }

func (c *fakeConfig) Scoped(string) api.PluginConfig { return &fakePluginConfig{data: c.data} }

type fakePluginConfig struct{ data map[string]any }

func (c *fakePluginConfig) Raw() map[string]any { return c.data }
func (c *fakePluginConfig) String(key, def string) string {
	if v, ok := c.data[key].(string); ok {
		return v
	}
	return def
}
func (c *fakePluginConfig) Int(key string, def int) int {
	switch v := c.data[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return def
}
func (c *fakePluginConfig) Bool(key string, def bool) bool {
	if v, ok := c.data[key].(bool); ok {
		return v
	}
	return def
}
func (c *fakePluginConfig) Duration(key string, def time.Duration) time.Duration {
	if v, ok := c.data[key].(time.Duration); ok {
		return v
	}
	return def
}

type fakeBus struct{}

func (fakeBus) Publish(context.Context, api.Event)             {}
func (fakeBus) Subscribe(string, api.Handler) api.Subscription { return fakeSub{} }

type fakeSub struct{}

func (fakeSub) Unsubscribe() {}

type fakeLogger struct{}

func (fakeLogger) Debug(string, ...any) {}
func (fakeLogger) Info(string, ...any)  {}
func (fakeLogger) Warn(string, ...any)  {}
func (fakeLogger) Error(string, ...any) {}
