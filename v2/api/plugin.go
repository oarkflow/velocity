// Package api defines the contracts shared by the Velocity v2 microkernel
// and every plugin. It contains interfaces only — no implementations live
// here. The kernel package implements Kernel/Registry/EventBus/ConfigProvider
// /Logger; each plugins/* package implements one or more of the service
// interfaces (StorageBackend, KVService, ObjectService, ...) declared
// throughout this package.
package api

import (
	"context"
	"time"
)

// Health reports a plugin's current operational status, surfaced through
// Kernel.Health() and typically exposed on a status/monitoring endpoint.
type Health struct {
	Status string // "ok", "degraded", "down"
	Detail string
}

// Plugin is the unit of extensibility in Velocity v2. Every subsystem —
// the storage engine, KV, object storage, secrets, crypto, auth,
// compliance, replication, SQL, search, the web/S3 gateway, metrics — is a
// Plugin. The kernel does nothing but resolve Plugin dependency order and
// drive this lifecycle; it has no built-in knowledge of what any plugin
// does.
type Plugin interface {
	// Name uniquely identifies the plugin, e.g. "storage-lsm", "kv", "auth-jwt".
	Name() string

	// Version is a free-form version string for the plugin build.
	Version() string

	// Dependencies lists the Names of plugins that must be Init'd (and
	// Start'd) before this one. The kernel topologically sorts the enabled
	// plugin set by this graph before booting; a cycle is a boot error.
	Dependencies() []string

	// Init wires the plugin against the kernel: look up services it depends
	// on via k.Registry().Lookup, register the services it provides via
	// k.Registry().Provide, and subscribe to cross-cutting events via
	// k.Events().Subscribe. Init must not start background work — that
	// belongs in Start. Init runs in dependency order.
	Init(ctx context.Context, k Kernel) error

	// Start begins any background work (timers, listeners, schedulers).
	// Runs in the same order as Init, after all plugins have Init'd.
	Start(ctx context.Context) error

	// Stop gracefully shuts down background work. Called in reverse
	// dependency order during kernel shutdown.
	Stop(ctx context.Context) error

	// Health reports current plugin health.
	Health() Health
}

// PluginWithOptionalDependencies is an extra interface a Plugin may
// implement alongside Plugin itself, for a dependency that should be
// Init'd first *if* it happens to be enabled, without requiring it —
// unlike Dependencies(), an optional dependency that isn't enabled is
// simply skipped rather than making Boot fail.
//
// This exists for plugins like the web gateway, which can look up an
// auth provider by service name and use it if present, but must still
// boot successfully in a manifest that enables no auth plugin at all.
// Without this, boot order between two plugins with no Dependencies()
// edge between them is unspecified (Boot iterates the enabled set,
// which is a map), so an optional lookup at Init time could race
// against the optional dependency's own Init.
type PluginWithOptionalDependencies interface {
	Plugin
	OptionalDependencies() []string
}

// Kernel is the facade every plugin receives in Init. It intentionally
// exposes only generic mechanisms (service discovery, events, config,
// logging) — it has no knowledge of KV, objects, secrets, or any other
// concrete subsystem. That knowledge lives entirely in plugins.
type Kernel interface {
	Registry() Registry
	Events() EventBus
	Config() ConfigProvider
	Logger() Logger
}

// Registry is the service directory plugins use to publish what they
// provide and discover what they depend on. Service names are plain
// strings by convention (see plugins/*/README or each plugin's doc
// comment for the name it registers under, e.g. "storage", "kv", "crypto",
// "auth", "compliance"). Callers type-assert the returned value to the
// interface they expect (e.g. api.KVService).
type Registry interface {
	// Provide registers a service under name. Returns an error if name is
	// already provided — services are not silently overwritten.
	Provide(name string, svc any) error

	// Lookup returns the service registered under name, if any.
	Lookup(name string) (any, bool)

	// MustLookup panics if name is not registered. Intended for use inside
	// Init/Start after dependency resolution guarantees the dependency's
	// Init has already run — a missing service at that point is a wiring
	// bug, not a runtime condition to handle gracefully.
	MustLookup(name string) any
}

// ConfigProvider hands out a config view scoped to a single plugin, so
// plugins never see each other's configuration.
type ConfigProvider interface {
	Scoped(pluginName string) PluginConfig
}

// PluginConfig is a single plugin's slice of the manifest's config map.
// Accessors take a default so plugins can be written against config keys
// that may be absent (e.g. running with defaults in a minimal manifest).
type PluginConfig interface {
	String(key, def string) string
	Int(key string, def int) int
	Bool(key string, def bool) bool
	Duration(key string, def time.Duration) time.Duration
	// Raw returns the underlying config map for plugins that need
	// structured values the typed accessors don't cover.
	Raw() map[string]any
}

// Logger is the structured logging facade handed to every plugin.
type Logger interface {
	Debug(msg string, kv ...any)
	Info(msg string, kv ...any)
	Warn(msg string, kv ...any)
	Error(msg string, kv ...any)
}

// ---------------------------------------------------------------------------
// Plugin descriptors, self-registration, config schemas, typed registry
// (v2.1.0 kernel contract).
//
// A Descriptor is the static, declarative half of a plugin: identity,
// version/API compatibility, dependency and service declarations (the
// capability grant the kernel enforces on the facade handed to Init),
// and the config schema the kernel validates the manifest against
// before Init runs. Plugins may expose one by implementing
// DescriptorProvider, or a package may self-register one (with a
// Factory) from init() via kernel.RegisterDescriptor so that a plain
// blank import is enough to make the plugin available to a
// registry-booted kernel — no central list to edit.
// ---------------------------------------------------------------------------

// PluginAPIVersion is the plugin/kernel contract version this build of
// package api implements. A Descriptor whose APIVersion has a different
// major component is refused at boot with a clear error instead of
// failing obscurely at runtime. An empty Descriptor.APIVersion means
// "built against the current API" and is accepted.
const PluginAPIVersion = "2.1"

// PluginFactory constructs a fresh, uninitialised plugin instance.
// enabled is the manifest's enabled set (canonical plugin names), so a
// factory whose constructor needs a dependency *name* that depends on
// the manifest (e.g. which storage backend is enabled) can resolve it;
// most factories ignore it. Factories must be side-effect free:
// construction must not open files, listeners, or goroutines — that is
// Init/Start's job — because the kernel may construct a candidate
// instance during reload validation and then discard it.
type PluginFactory func(enabled map[string]bool) (Plugin, error)

// ServiceDescriptor declares one service a plugin provides.
type ServiceDescriptor struct {
	Name string
	// Version is the service interface version (semver-ish "x.y[.z]").
	// Empty means the plugin's own Version().
	Version string
}

// Descriptor declares a plugin to the kernel. Name is the canonical
// plugin name (must equal Plugin.Name()); Aliases are additional
// manifest names that resolve to it (e.g. manifest "auth-mfa" for the
// plugin whose Name() is "mfa").
type Descriptor struct {
	Name        string
	Version     string // must match Plugin.Version() when both are set
	APIVersion  string // see PluginAPIVersion; empty = current
	Description string
	Aliases     []string

	// Dependencies / OptionalDependencies mirror the Plugin methods of
	// the same name. Entries may name a plugin (canonical or alias) or
	// a service another plugin provides (e.g. "crypto"); the kernel
	// resolves service entries to the providing plugin for ordering.
	// When a Descriptor is registered, these are used for ordering and
	// reload-affected computation before/without constructing the
	// plugin; the constructed instance's own methods win when they
	// disagree (constructor-injected dependency names).
	Dependencies         []string
	OptionalDependencies []string

	// Provides lists the services this plugin registers. The kernel
	// refuses Provide calls for undeclared services when Provides is
	// non-empty, and uses it to resolve service-named dependencies and
	// plugin-named lookups.
	Provides []ServiceDescriptor

	// RequiresServices / OptionalServices are the capability grant:
	// the only services (beyond its own Provides and services of its
	// declared dependency plugins) this plugin may Lookup through its
	// facade. OptionalServices additionally mark the providing plugin
	// as an optional dependency for ordering/reload-rebinding.
	RequiresServices []string
	OptionalServices []string

	// Capabilities are free-form capability strings the plugin
	// declares (e.g. "operation.dispatch"), surfaced for conformance
	// tooling; the kernel does not interpret them.
	Capabilities []string

	// ConfigSchema, when non-nil, is validated against the manifest
	// config before Init: unknown keys and wrong-typed values are
	// boot/reload errors, never silent defaults.
	ConfigSchema *ConfigSchema

	// Factory constructs instances for registry boot/reload. May be
	// nil for descriptors that only annotate an instance supplied
	// directly to Kernel.Boot.
	Factory PluginFactory
}

// DescriptorProvider is implemented by plugins that carry their own
// descriptor. It takes precedence over a registered descriptor's
// declarative fields (the registered Factory is kept).
type DescriptorProvider interface {
	Plugin
	Descriptor() Descriptor
}

// ConfigFieldType is the declared type of one config key.
type ConfigFieldType string

const (
	ConfigString   ConfigFieldType = "string"
	ConfigInt      ConfigFieldType = "int"
	ConfigFloat    ConfigFieldType = "float"
	ConfigBool     ConfigFieldType = "bool"
	ConfigDuration ConfigFieldType = "duration"
	ConfigList     ConfigFieldType = "list"
	ConfigMap      ConfigFieldType = "map"
	ConfigAny      ConfigFieldType = "any"
)

// ConfigField declares one accepted config key.
type ConfigField struct {
	Type        ConfigFieldType
	Required    bool
	Description string
}

// ConfigSchema declares the config keys a plugin accepts. Keys
// starting with "_" (e.g. "_notes" in the shipped manifests) are
// always allowed as operator annotations and are not validated.
type ConfigSchema struct {
	Fields map[string]ConfigField
	// AllowUnknown disables the unknown-key error (type checks for
	// declared fields still apply). Default false: strict.
	AllowUnknown bool
}

// ConfigSchemaProvider is the typed config-schema contribution point.
// The kernel also accepts the looser shape
// ConfigSchema() map[string]any (key -> type name string such as
// "int"/"float"/"string"/"bool"/"duration", or an example value whose
// type is inferred) for plugins written against that convention.
type ConfigSchemaProvider interface {
	Plugin
	ConfigSchema() *ConfigSchema
}

// ServiceEntry is one provided service in the multi-provider registry.
type ServiceEntry struct {
	Name     string
	Version  string
	Provider string // plugin Name() that provided it ("" = host)
	Service  any
}

// MultiProviderRegistry is the typed, versioned, multi-provider
// extension of Registry implemented by the kernel. The plain Registry
// interface is unchanged so existing plugins/stubs keep working;
// plugins that want versioning or multiple providers per service name
// type-assert to this interface.
//
// Provide (from Registry) registers the single primary provider for a
// name and errors on collision, as before. ProvideVersioned registers
// an additional provider under the same name (multi-provider);
// Lookup returns the primary (first) provider, LookupAll returns
// every provider, and LookupVersion returns the highest-versioned
// provider satisfying a constraint of the form "x", "x.y", "x.y.z"
// (exact prefix) or ">=x.y.z".
type MultiProviderRegistry interface {
	Registry
	ProvideVersioned(name, version string, svc any) error
	LookupAll(name string) []ServiceEntry
	LookupVersion(name, constraint string) (any, bool)
}

// LookupAs is the typed convenience over Registry.Lookup: it returns
// the service registered under name asserted to T.
func LookupAs[T any](reg Registry, name string) (T, bool) {
	var zero T
	svc, ok := reg.Lookup(name)
	if !ok {
		return zero, false
	}
	typed, ok := svc.(T)
	return typed, ok
}

// LookupAllAs returns every provider of name that implements T, via
// MultiProviderRegistry when available (falling back to the single
// Lookup result for plain registries).
func LookupAllAs[T any](reg Registry, name string) []T {
	if multi, ok := reg.(MultiProviderRegistry); ok {
		var out []T
		for _, e := range multi.LookupAll(name) {
			if typed, ok := e.Service.(T); ok {
				out = append(out, typed)
			}
		}
		return out
	}
	if typed, ok := LookupAs[T](reg, name); ok {
		return []T{typed}
	}
	return nil
}
