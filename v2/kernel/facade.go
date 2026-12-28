package kernel

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/oarkflow/velocity/v2/api"
)

// pluginFacade is the capability-scoped api.Kernel one plugin
// receives in Init — the trust boundary the old honour-system facade
// lacked:
//
//   - Config: only the plugin's own config (canonical name or alias);
//     asking for another plugin's config panics (recovered by the
//     kernel as an Init error during Init).
//   - Registry: Provide only declared services (when the descriptor
//     declares Provides); Lookup only declared services
//     (RequiresServices/OptionalServices/own Provides) or services
//     provided by declared dependency plugins.
//   - Events: Publish stamps the authenticated Source (the plugin's
//     name, overwriting whatever the plugin set); Subscribe is
//     tracked and auto-unsubscribed when the plugin stops.
//   - The facade is invalidated when the plugin stops: a retained
//     facade can no longer look up/provide/subscribe/publish.
//
// In-process plugins are still trusted code (they can import
// anything); this stops accidental and casual cross-plugin access
// through the kernel API, which is the boundary the kernel owns.
type pluginFacade struct {
	k      *Kernel
	record *pluginRecord
	valid  atomic.Bool
}

func (f *pluginFacade) Registry() api.Registry     { return &scopedRegistry{facade: f} }
func (f *pluginFacade) Events() api.EventBus       { return &scopedEvents{facade: f} }
func (f *pluginFacade) Config() api.ConfigProvider { return &scopedConfig{facade: f} }
func (f *pluginFacade) Logger() api.Logger         { return f.record.log }

var _ api.Kernel = (*pluginFacade)(nil)

func (f *pluginFacade) invalidate() { f.valid.Store(false) }

// --- config ---

type scopedConfig struct{ facade *pluginFacade }

func (c *scopedConfig) Scoped(pluginName string) api.PluginConfig {
	f := c.facade
	rec := f.record
	if pluginName != rec.info.name && !containsString(rec.info.desc.Aliases, pluginName) {
		panic(fmt.Sprintf("kernel: plugin %q may not read config of plugin %q (capability-scoped facade)", rec.info.name, pluginName))
	}
	if !f.valid.Load() {
		panic(fmt.Sprintf("kernel: plugin %q used its kernel facade after Stop", rec.info.name))
	}
	f.k.mu.RLock()
	store := f.k.cfg
	f.k.mu.RUnlock()
	names := append([]string{rec.info.name}, rec.info.desc.Aliases...)
	return &pluginConfig{
		plugin: rec.info.name,
		data:   store.get(names...),
		schema: rec.info.desc.ConfigSchema,
		log:    rec.log,
	}
}

var _ api.ConfigProvider = (*scopedConfig)(nil)

// --- registry ---

type scopedRegistry struct{ facade *pluginFacade }

func (s *scopedRegistry) Provide(name string, svc any) error {
	return s.provide(name, "", svc, false)
}

func (s *scopedRegistry) ProvideVersioned(name, version string, svc any) error {
	return s.provide(name, version, svc, true)
}

func (s *scopedRegistry) provide(name, version string, svc any, multi bool) error {
	f := s.facade
	rec := f.record
	if !f.valid.Load() {
		return fmt.Errorf("kernel: plugin %q used its kernel facade after Stop", rec.info.name)
	}
	declaredVersion, declared := rec.declaredService(name)
	if len(rec.info.desc.Provides) > 0 && !declared {
		return fmt.Errorf("kernel: plugin %q may not provide undeclared service %q (declared: %v)", rec.info.name, name, rec.providedNames())
	}
	if version == "" {
		version = declaredVersion
	}
	if version == "" {
		version = rec.info.desc.Version
	}
	if err := f.k.reg.provide(rec.info.name, name, version, svc, multi); err != nil {
		return err
	}
	rec.trackProvided(name)
	return nil
}

// allowedLookup reports whether the facade may look up name, given
// the entry it resolves to (nil when unregistered: an optional lookup
// for an absent declared service is fine and returns not-found).
func (s *scopedRegistry) allowedLookup(name string, entry *api.ServiceEntry) bool {
	rec := s.facade.record
	if !rec.info.declared {
		return true // legacy plugin without a descriptor: see pluginInfo.declared
	}
	if rec.declaredLookup(name) {
		return true
	}
	if entry != nil {
		if rec.declaredLookup(entry.Name) {
			return true
		}
		if entry.Provider == rec.info.name {
			return true
		}
		// Services of declared dependency plugins (hard or optional,
		// resolved through the universe at Init time).
		if rec.depPlugins[entry.Provider] {
			return true
		}
		// Host-provided services are part of the embedding contract.
		if entry.Provider == "" {
			return true
		}
	}
	return false
}

func (s *scopedRegistry) Lookup(name string) (any, bool) {
	f := s.facade
	if !f.valid.Load() {
		return nil, false
	}
	entry, ok := f.k.reg.lookupEntry(name)
	if !ok {
		// Absent service: allowed only as a declared/optional lookup;
		// undeclared probing for other plugins' services is refused
		// the same way as a present-but-undeclared one, so the
		// response doesn't leak what exists.
		if s.allowedLookup(name, nil) {
			return nil, false
		}
		f.k.log.Warn("plugin lookup of undeclared service refused", "plugin", f.record.info.name, "service", name)
		return nil, false
	}
	if !s.allowedLookup(name, &entry) {
		f.k.log.Warn("plugin lookup of undeclared service refused", "plugin", f.record.info.name, "service", name, "provider", entry.Provider)
		return nil, false
	}
	return entry.Service, true
}

func (s *scopedRegistry) MustLookup(name string) any {
	svc, ok := s.Lookup(name)
	if !ok {
		panic(fmt.Sprintf("kernel: plugin %q required service %q is not available (not registered, or not declared in its descriptor/dependencies)", s.facade.record.info.name, name))
	}
	return svc
}

func (s *scopedRegistry) LookupAll(name string) []api.ServiceEntry {
	f := s.facade
	if !f.valid.Load() {
		return nil
	}
	entries := f.k.reg.LookupAll(name)
	var out []api.ServiceEntry
	for i := range entries {
		if s.allowedLookup(name, &entries[i]) {
			out = append(out, entries[i])
		}
	}
	return out
}

func (s *scopedRegistry) LookupVersion(name, constraint string) (any, bool) {
	// Version selection over the allowed set.
	entries := s.LookupAll(name)
	var best *api.ServiceEntry
	for i := range entries {
		if !versionSatisfies(entries[i].Version, constraint) {
			continue
		}
		if best == nil || compareVersions(entries[i].Version, best.Version) > 0 {
			best = &entries[i]
		}
	}
	if best == nil {
		return nil, false
	}
	return best.Service, true
}

var _ api.Registry = (*scopedRegistry)(nil)
var _ api.MultiProviderRegistry = (*scopedRegistry)(nil)

// --- events ---

type scopedEvents struct{ facade *pluginFacade }

func (e *scopedEvents) Publish(ctx context.Context, ev api.Event) {
	f := e.facade
	if !f.valid.Load() {
		f.k.log.Warn("plugin published event after Stop, dropped", "plugin", f.record.info.name, "topic", ev.Topic)
		return
	}
	// Authenticated source: the kernel, not the plugin, says who
	// published. Forging another plugin's Source is impossible
	// through the facade.
	ev.Source = f.record.info.name
	f.k.bus.Publish(ctx, ev)
}

func (e *scopedEvents) Subscribe(topic string, h api.Handler) api.Subscription {
	f := e.facade
	if !f.valid.Load() {
		return deadSubscription{}
	}
	sub := f.k.bus.Subscribe(topic, h)
	f.record.trackSubscription(sub)
	return sub
}

func (e *scopedEvents) HasSubscribers(topic string) bool {
	return e.facade.k.bus.HasSubscribers(topic)
}

var _ api.EventBus = (*scopedEvents)(nil)

type deadSubscription struct{}

func (deadSubscription) Unsubscribe() {}

// --- record bookkeeping helpers ---

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// pluginRecord is the kernel-owned identity of one running (or
// staged) plugin: instance, descriptor, facade, and everything it
// provided/subscribed so stop/rollback can undo exactly that.
type pluginRecord struct {
	info       *pluginInfo
	plugin     api.Plugin
	facade     *pluginFacade
	log        api.Logger
	depPlugins map[string]bool // resolved hard+optional dependency plugins

	mu       sync.Mutex
	provided []string
	subs     []api.Subscription
	state    pluginState
}

type pluginState int

const (
	pStateRegistered pluginState = iota
	pStateInitialised
	pStateStarted
	pStateStopped
	pStateFailed
)

func (s pluginState) String() string {
	switch s {
	case pStateRegistered:
		return "registered"
	case pStateInitialised:
		return "initialised"
	case pStateStarted:
		return "started"
	case pStateStopped:
		return "stopped"
	case pStateFailed:
		return "failed"
	}
	return "unknown"
}

func (r *pluginRecord) declaredService(name string) (version string, declared bool) {
	for _, svc := range r.info.desc.Provides {
		if svc.Name == name {
			return svc.Version, true
		}
	}
	return "", false
}

func (r *pluginRecord) providedNames() []string {
	names := make([]string, 0, len(r.info.desc.Provides))
	for _, svc := range r.info.desc.Provides {
		names = append(names, svc.Name)
	}
	return names
}

// declaredLookup: own provides, required/optional services, and
// dependency entries themselves (a plugin may look up the service
// named by its dependency entry, e.g. "crypto" or "auth-oidc").
func (r *pluginRecord) declaredLookup(name string) bool {
	if _, ok := r.declaredService(name); ok {
		return true
	}
	if containsString(r.info.desc.RequiresServices, name) ||
		containsString(r.info.desc.OptionalServices, name) ||
		containsString(r.info.deps, name) ||
		containsString(r.info.optDeps, name) {
		return true
	}
	// A dependency plugin's name/alias resolves to its primary
	// service; looking it up by plugin name is declared by the dep.
	return r.depPlugins[name]
}

func (r *pluginRecord) trackProvided(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !containsString(r.provided, name) {
		r.provided = append(r.provided, name)
	}
}

func (r *pluginRecord) trackSubscription(sub api.Subscription) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subs = append(r.subs, sub)
}

// cleanup undoes everything the record registered: subscriptions
// first (no more deliveries), then registry entries, then facade
// invalidation. Safe to call repeatedly.
func (r *pluginRecord) cleanup(k *Kernel) {
	r.mu.Lock()
	subs := r.subs
	provided := r.provided
	r.subs = nil
	r.provided = nil
	r.mu.Unlock()
	for _, sub := range subs {
		sub.Unsubscribe()
	}
	k.reg.removeProvider(r.info.name, provided)
	if r.facade != nil {
		r.facade.invalidate()
	}
}
