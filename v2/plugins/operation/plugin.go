package operation

import (
	"context"

	"github.com/oarkflow/velocity/v2/api"
)

const pluginName = "operation"

// Plugin provides api.OperationRegistry as service "operation".
// Optional dependency: "kv" (idempotency persistence under ops/).
type Plugin struct {
	reg *Registry
	kv  api.KVService
	log api.Logger
}

type PluginOption func(*Plugin)

func WithPluginKV(kv api.KVService) PluginOption { return func(p *Plugin) { p.kv = kv } }

func New(opts ...PluginOption) *Plugin {
	p := &Plugin{}
	for _, o := range opts {
		o(p)
	}
	return p
}

func (p *Plugin) Name() string                   { return pluginName }
func (p *Plugin) Version() string                { return "2.1.0" }
func (p *Plugin) Dependencies() []string         { return nil }
func (p *Plugin) OptionalDependencies() []string { return []string{"kv"} }

// ConfigSchema declares accepted config keys (conformance kit).
func (p *Plugin) ConfigSchema() map[string]any {
	return map[string]any{"quota_per_tenant_operation": "int", "rate_limit_per_second": "float"}
}
func (p *Plugin) Capabilities() []string { return []string{"operation.dispatch"} }

// Registry returns the live registry (valid after Init; created lazily
// so embedders can register before Boot).
func (p *Plugin) Registry() *Registry {
	if p.reg == nil {
		p.reg = NewRegistry(WithKV(p.kv))
	}
	return p.reg
}

func (p *Plugin) Init(_ context.Context, k api.Kernel) error {
	p.log = k.Logger()
	if p.kv == nil {
		if svc, ok := k.Registry().Lookup("kv"); ok {
			if kv, ok := svc.(api.KVService); ok {
				p.kv = kv
			}
		}
	}
	reg := p.Registry()
	if p.kv != nil && reg.kv == nil {
		reg.kv = p.kv
	}
	cfg := k.Config().Scoped(pluginName)
	if q := cfg.Int("quota_per_tenant_operation", 0); q > 0 {
		reg.Use(QuotaInterceptor(q))
	}
	return k.Registry().Provide("operation", api.OperationRegistry(reg))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error  { return nil }
func (p *Plugin) Health() api.Health {
	n := 0
	if p.reg != nil {
		n = len(p.reg.List())
	}
	return api.Health{Status: "ok", Detail: "operations registered: " + intString(int64(n))}
}

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
