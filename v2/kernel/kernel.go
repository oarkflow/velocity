// Package kernel implements the Velocity v2 microkernel: plugin
// lifecycle (dependency-ordered boot/shutdown/reload), a typed
// multi-provider service registry, a cross-cutting event bus,
// capability-scoped config, descriptor self-registration, and slog
// logging. It has zero knowledge of KV, objects, secrets, or any other
// concrete subsystem, and zero external dependencies: the BCL manifest
// loader lives in kernel/manifestbcl so embedders who build a
// Manifest in code don't link the config stack.
package kernel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Version is the Velocity release version.
const Version = "2.1.0"

// Kernel states. Lifecycle transitions are serialised by a mutex, so
// Reload racing Shutdown (the manifest-watch goroutine vs the signal
// handler) cannot interleave: one completes, then the other observes
// the resulting state and acts or refuses accordingly.
type kernelState int

const (
	stateNew kernelState = iota
	stateBooting
	stateRunning
	stateReloading
	stateShuttingDown
	stateStopped
	stateFailed
)

func (s kernelState) String() string {
	switch s {
	case stateNew:
		return "new"
	case stateBooting:
		return "booting"
	case stateRunning:
		return "running"
	case stateReloading:
		return "reloading"
	case stateShuttingDown:
		return "shutting-down"
	case stateStopped:
		return "stopped"
	case stateFailed:
		return "failed"
	}
	return "unknown"
}

// Option configures a Kernel. Every kernel parameter is configurable
// via an optional config function; New(manifest) alone is the
// production default.
type Option func(*Kernel)

// WithLogger sets the structured logger (slog). Plugins receive a
// per-plugin child logger carrying plugin=<name>.
func WithLogger(l *slog.Logger) Option {
	return func(k *Kernel) {
		if l != nil {
			k.slog = l
			k.log = &slogLogger{l: l}
		}
	}
}

// WithAPILogger sets a custom api.Logger implementation.
func WithAPILogger(l api.Logger) Option {
	return func(k *Kernel) {
		if l != nil {
			k.log = l
		}
	}
}

// WithLogLevel sets the default slog handler's level (ignored when
// WithLogger/WithAPILogger supplies a logger).
func WithLogLevel(level slog.Level) Option {
	return func(k *Kernel) { k.logLevel = level }
}

// WithAllowEmpty permits booting/reloading to zero enabled plugins.
// Default: refused — a garbage or emptied manifest must fail loudly,
// not silently run nothing.
func WithAllowEmpty(allow bool) Option {
	return func(k *Kernel) { k.allowEmpty = allow }
}

// WithAllowUnknownManifestPlugins permits manifest blocks naming
// plugins this binary doesn't know (e.g. a shared manifest across
// build profiles). Default: unknown names are a boot error, so a
// typo'd plugin name cannot silently disable a subsystem.
func WithAllowUnknownManifestPlugins(allow bool) Option {
	return func(k *Kernel) { k.allowUnknown = allow }
}

// WithDescriptors registers descriptors with this kernel only (in
// addition to the global registry), for embedders/tests that don't
// want init()-time global registration.
func WithDescriptors(descriptors ...api.Descriptor) Option {
	return func(k *Kernel) { k.localDescriptors = append(k.localDescriptors, descriptors...) }
}

// WithPluginTimeout bounds each plugin Init/Start/Stop call. A plugin
// that ignores its context is abandoned after the timeout (logged);
// the lifecycle operation proceeds. Zero (default) means only the
// caller's context bounds the call.
func WithPluginTimeout(d time.Duration) Option {
	return func(k *Kernel) { k.pluginTimeout = d }
}

// Kernel is the microkernel: lifecycle driver plus the host-side
// api.Kernel facade. Construct with New, then Boot (explicit plugin
// instances) or BootRegistered (descriptor factories, the
// blank-import path), optionally Reload/ReloadRegistered, then
// Shutdown.
type Kernel struct {
	reg *registry
	bus *eventBus

	slog     *slog.Logger
	log      api.Logger
	logLevel slog.Level

	allowEmpty       bool
	allowUnknown     bool
	pluginTimeout    time.Duration
	localDescriptors []api.Descriptor

	// lifecycleMu serialises Boot/Reload/Shutdown.
	lifecycleMu sync.Mutex
	// mu guards the fields below for concurrent readers
	// (Health/Manifest/State/host facade).
	mu       sync.RWMutex
	state    kernelState
	manifest Manifest
	cfg      *configStore
	records  map[string]*pluginRecord // canonical name -> running record
	order    []string                 // running plugins, dependency order
	universe *universe                // last resolved universe (alias/service resolution)
}

// New constructs a Kernel for the given manifest.
func New(m Manifest, opts ...Option) *Kernel {
	k := &Kernel{
		manifest: m,
		cfg:      newConfigStore(m),
		records:  make(map[string]*pluginRecord),
		logLevel: slog.LevelInfo,
	}
	for _, opt := range opts {
		opt(k)
	}
	if k.log == nil {
		sl := newSlogLogger(k.logLevel)
		k.slog = sl.l
		k.log = sl
	}
	k.reg = newRegistry()
	k.reg.resolveAlias = k.resolveServiceAlias
	k.bus = newEventBus(k.log)
	return k
}

// --- host facade (unrestricted; plugins get pluginFacade) ---

func (k *Kernel) Registry() api.Registry     { return k.reg }
func (k *Kernel) Events() api.EventBus       { return k.bus }
func (k *Kernel) Config() api.ConfigProvider { return hostConfig{k: k} }
func (k *Kernel) Logger() api.Logger         { return k.log }

var _ api.Kernel = (*Kernel)(nil)

// State reports the kernel lifecycle state.
func (k *Kernel) State() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.state.String()
}

func (k *Kernel) setState(s kernelState) {
	k.mu.Lock()
	k.state = s
	k.mu.Unlock()
}

// Manifest returns the manifest currently in effect.
func (k *Kernel) Manifest() Manifest {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.manifest
}

// PluginStates reports each running plugin's lifecycle state.
func (k *Kernel) PluginStates() map[string]string {
	k.mu.RLock()
	records := make(map[string]*pluginRecord, len(k.records))
	for name, rec := range k.records {
		records[name] = rec
	}
	k.mu.RUnlock()
	out := make(map[string]string, len(records))
	for name, rec := range records {
		rec.mu.Lock()
		out[name] = rec.state.String()
		rec.mu.Unlock()
	}
	return out
}

// Health reports every running plugin's Health(), keyed by canonical
// name. A panicking Health() is reported as down, not a crash.
func (k *Kernel) Health() map[string]api.Health {
	k.mu.RLock()
	order := append([]string{}, k.order...)
	records := make(map[string]*pluginRecord, len(k.records))
	for name, rec := range k.records {
		records[name] = rec
	}
	k.mu.RUnlock()
	h := make(map[string]api.Health, len(order))
	for _, name := range order {
		rec := records[name]
		if rec == nil {
			continue
		}
		h[name] = callHealth(rec.plugin)
	}
	return h
}

func callHealth(p api.Plugin) (h api.Health) {
	defer func() {
		if r := recover(); r != nil {
			h = api.Health{Status: "down", Detail: fmt.Sprintf("Health() panicked: %v", r)}
		}
	}()
	return p.Health()
}

// Descriptors returns the descriptors this kernel can boot from the
// registry (global + local), sorted by name.
func (k *Kernel) Descriptors() []api.Descriptor {
	byName := make(map[string]api.Descriptor)
	for _, d := range RegisteredDescriptors() {
		byName[d.Name] = d
	}
	for _, d := range k.localDescriptors {
		byName[d.Name] = d
	}
	out := make([]api.Descriptor, 0, len(byName))
	for _, d := range byName {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (k *Kernel) descriptorFor(name string) (api.Descriptor, bool) {
	for _, d := range k.localDescriptors {
		if d.Name == name || containsString(d.Aliases, name) {
			return d, true
		}
	}
	return LookupDescriptor(name)
}

func (k *Kernel) canonicalName(name string) (string, bool) {
	k.mu.RLock()
	u := k.universe
	k.mu.RUnlock()
	if u != nil {
		if canonical, ok := u.canonical(name); ok {
			return canonical, true
		}
	}
	if d, ok := k.descriptorFor(name); ok {
		return d.Name, true
	}
	return "", false
}

// resolveServiceAlias maps a plugin name/alias to its primary
// provided service name (registry Lookup fallback).
func (k *Kernel) resolveServiceAlias(name string) (string, bool) {
	k.mu.RLock()
	u := k.universe
	k.mu.RUnlock()
	if u != nil {
		if canonical, ok := u.canonical(name); ok {
			if info := u.byName[canonical]; info != nil && len(info.desc.Provides) > 0 {
				return info.desc.Provides[0].Name, true
			}
		}
	}
	if d, ok := k.descriptorFor(name); ok && len(d.Provides) > 0 {
		return d.Provides[0].Name, true
	}
	return "", false
}

// --- descriptor / info resolution ---

// infoForInstance builds the pluginInfo for a constructed instance,
// merging (in increasing precedence) a registered descriptor, the
// plugin's own Descriptor()/ConfigSchema()/Capabilities(), and the
// instance's Name/Version/Dependencies methods. Version() is checked:
// a descriptor/instance version mismatch or an incompatible
// APIVersion is an error, as is an unparseable version.
func (k *Kernel) infoForInstance(p api.Plugin) (*pluginInfo, error) {
	if p == nil {
		return nil, fmt.Errorf("kernel: nil plugin supplied")
	}
	name, err := callName(p)
	if err != nil {
		return nil, err
	}
	desc, declared := k.descriptorFor(name)
	if provider, ok := p.(api.DescriptorProvider); ok {
		declared = true
		own := safeDescriptor(provider)
		factory := desc.Factory
		desc = mergeDescriptor(desc, own)
		if desc.Factory == nil {
			desc.Factory = factory
		}
	}
	if desc.Name == "" {
		desc.Name = name
	}
	if desc.Name != name && !containsString(desc.Aliases, name) {
		return nil, fmt.Errorf("kernel: descriptor name %q does not match plugin Name() %q", desc.Name, name)
	}
	version := safeVersion(p)
	if version != "" {
		if _, ok := parseVersion(version); !ok {
			return nil, fmt.Errorf("kernel: plugin %q Version() %q is not a version (want x.y[.z])", name, version)
		}
	}
	if desc.Version != "" && version != "" && compareVersions(desc.Version, version) != 0 {
		return nil, fmt.Errorf("kernel: plugin %q descriptor version %s does not match Version() %s", name, desc.Version, version)
	}
	if desc.Version == "" {
		desc.Version = version
	}
	if desc.APIVersion != "" {
		if err := checkAPIVersion(name, desc.APIVersion); err != nil {
			return nil, err
		}
	}
	if declared {
		if err := validateDescriptor(desc); err != nil {
			return nil, err
		}
	}
	// Config schema contribution points (typed, then loose map shape).
	if provider, ok := p.(api.ConfigSchemaProvider); ok {
		desc.ConfigSchema = mergeSchemas(desc.ConfigSchema, safeConfigSchema(provider))
	} else if loose, ok := p.(interface{ ConfigSchema() map[string]any }); ok {
		desc.ConfigSchema = mergeSchemas(desc.ConfigSchema, schemaFromLoose(safeLooseSchema(loose)))
	}
	if provider, ok := p.(interface{ Capabilities() []string }); ok {
		for _, c := range safeCapabilities(provider) {
			if !containsString(desc.Capabilities, c) {
				desc.Capabilities = append(desc.Capabilities, c)
			}
		}
	}
	deps := safeDeps(p)
	if len(deps) == 0 {
		deps = desc.Dependencies
	}
	var optDeps []string
	if opt, ok := p.(api.PluginWithOptionalDependencies); ok {
		optDeps = safeOptDeps(opt)
	}
	if len(optDeps) == 0 {
		optDeps = desc.OptionalDependencies
	}
	return &pluginInfo{name: name, desc: desc, deps: deps, optDeps: optDeps, instance: p, declared: declared}, nil
}

// infoForDescriptor builds pluginInfo without constructing the plugin
// (universe entries for disabled/registered plugins).
func infoForDescriptor(d api.Descriptor) *pluginInfo {
	return &pluginInfo{name: d.Name, desc: d, deps: d.Dependencies, optDeps: d.OptionalDependencies, declared: true}
}

func mergeDescriptor(base, overlay api.Descriptor) api.Descriptor {
	out := base
	if overlay.Name != "" {
		out.Name = overlay.Name
	}
	if overlay.Version != "" {
		out.Version = overlay.Version
	}
	if overlay.APIVersion != "" {
		out.APIVersion = overlay.APIVersion
	}
	if overlay.Description != "" {
		out.Description = overlay.Description
	}
	if len(overlay.Aliases) > 0 {
		out.Aliases = overlay.Aliases
	}
	if len(overlay.Dependencies) > 0 {
		out.Dependencies = overlay.Dependencies
	}
	if len(overlay.OptionalDependencies) > 0 {
		out.OptionalDependencies = overlay.OptionalDependencies
	}
	if len(overlay.Provides) > 0 {
		out.Provides = overlay.Provides
	}
	if len(overlay.RequiresServices) > 0 {
		out.RequiresServices = overlay.RequiresServices
	}
	if len(overlay.OptionalServices) > 0 {
		out.OptionalServices = overlay.OptionalServices
	}
	if len(overlay.Capabilities) > 0 {
		out.Capabilities = overlay.Capabilities
	}
	if overlay.ConfigSchema != nil {
		out.ConfigSchema = mergeSchemas(out.ConfigSchema, overlay.ConfigSchema)
	}
	if overlay.Factory != nil {
		out.Factory = overlay.Factory
	}
	return out
}

func callName(p api.Plugin) (name string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("kernel: plugin Name() panicked: %v", r)
		}
	}()
	name = p.Name()
	if name == "" {
		err = fmt.Errorf("kernel: plugin with empty Name()")
	}
	return name, err
}

func safeVersion(p api.Plugin) (v string) {
	defer func() { _ = recover() }()
	return p.Version()
}

func safeDeps(p api.Plugin) (deps []string) {
	defer func() { _ = recover() }()
	return append([]string{}, p.Dependencies()...)
}

func safeOptDeps(p api.PluginWithOptionalDependencies) (deps []string) {
	defer func() { _ = recover() }()
	return append([]string{}, p.OptionalDependencies()...)
}

func safeDescriptor(p api.DescriptorProvider) (d api.Descriptor) {
	defer func() { _ = recover() }()
	return p.Descriptor()
}

func safeConfigSchema(p api.ConfigSchemaProvider) (s *api.ConfigSchema) {
	defer func() { _ = recover() }()
	return p.ConfigSchema()
}

func safeLooseSchema(p interface{ ConfigSchema() map[string]any }) (m map[string]any) {
	defer func() { _ = recover() }()
	return p.ConfigSchema()
}

func safeCapabilities(p interface{ Capabilities() []string }) (c []string) {
	defer func() { _ = recover() }()
	return p.Capabilities()
}

// buildUniverse assembles the resolution universe from candidate
// infos plus every registered descriptor not already represented, so
// service-name dependencies resolve even when the provider instance
// wasn't in the supplied list.
func (k *Kernel) buildUniverse(candidates []*pluginInfo) (*universe, error) {
	seen := make(map[string]bool, len(candidates))
	infos := append([]*pluginInfo{}, candidates...)
	for _, info := range candidates {
		seen[info.name] = true
	}
	for _, d := range k.Descriptors() {
		if !seen[d.Name] {
			infos = append(infos, infoForDescriptor(d))
			seen[d.Name] = true
		}
	}
	return newUniverse(infos)
}

// canonicalEnabled canonicalises an enabled set through aliases and
// validates it against the universe and the manifest.
func (k *Kernel) canonicalEnabled(u *universe, manifest Manifest, enabled map[string]bool) (map[string]bool, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	if !k.allowUnknown {
		for _, spec := range manifest.Plugins {
			if _, ok := u.canonical(spec.Name); !ok {
				return nil, fmt.Errorf("kernel: manifest lists plugin %q, which is not registered in this binary (typo, or wrong build profile?)", spec.Name)
			}
		}
	}
	out := make(map[string]bool, len(enabled))
	for name, on := range enabled {
		if !on {
			continue
		}
		canonical, ok := u.canonical(name)
		if !ok {
			return nil, fmt.Errorf("kernel: plugin %q is enabled but not registered in this binary", name)
		}
		out[canonical] = true
	}
	if len(out) == 0 && !k.allowEmpty {
		return nil, fmt.Errorf("kernel: refusing to boot with zero enabled plugins (garbage or emptied manifest? pass WithAllowEmpty to permit)")
	}
	return out, nil
}

// validateConfigs schema-checks every enabled plugin's manifest
// config before anything is Init'd.
func (k *Kernel) validateConfigs(u *universe, manifest Manifest, enabled map[string]bool) error {
	for name := range enabled {
		info := u.byName[name]
		if info == nil || info.desc.ConfigSchema == nil {
			continue
		}
		names := append([]string{name}, info.desc.Aliases...)
		spec, _ := manifest.specFor(names...)
		if err := validateConfig(name, info.desc.ConfigSchema, spec.Config); err != nil {
			return err
		}
	}
	return nil
}

// --- lifecycle primitives ---

// callLifecycle runs one plugin callback with panic recovery and the
// configured per-plugin timeout.
func (k *Kernel) callLifecycle(ctx context.Context, plugin, phase string, fn func(context.Context) error) error {
	if k.pluginTimeout <= 0 {
		return callRecovered(plugin, phase, func() error { return fn(ctx) })
	}
	ctx, cancel := context.WithTimeout(ctx, k.pluginTimeout)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- callRecovered(plugin, phase, func() error { return fn(ctx) })
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		k.log.Error("plugin lifecycle call timed out, abandoning it", "plugin", plugin, "phase", phase, "timeout", k.pluginTimeout.String())
		return fmt.Errorf("kernel: plugin %q %s timed out after %s", plugin, phase, k.pluginTimeout)
	}
}

func callRecovered(plugin, phase string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("kernel: plugin %q %s panicked: %v", plugin, phase, r)
		}
	}()
	return fn()
}

func (k *Kernel) newRecord(info *pluginInfo, u *universe, enabled map[string]bool) *pluginRecord {
	hard, optional, _ := u.edges(info, enabled)
	depPlugins := make(map[string]bool)
	for _, dep := range append(append([]string{}, hard...), optional...) {
		depPlugins[dep] = true
	}
	log := k.log
	if sl, ok := log.(*slogLogger); ok {
		log = sl.withPlugin(info.name)
	}
	rec := &pluginRecord{
		info:       info,
		plugin:     info.instance,
		log:        log,
		depPlugins: depPlugins,
		state:      pStateRegistered,
	}
	rec.facade = &pluginFacade{k: k, record: rec}
	rec.facade.valid.Store(true)
	return rec
}

// initRecord Inits one record. On failure the record's partial
// provides/subscriptions are cleaned up and Stop is attempted (Stop
// must be safe after a failed/partial Init; panics are recovered).
func (k *Kernel) initRecord(ctx context.Context, rec *pluginRecord) error {
	err := k.callLifecycle(ctx, rec.info.name, "Init", func(ctx context.Context) error {
		return rec.plugin.Init(ctx, rec.facade)
	})
	if err != nil {
		rec.mu.Lock()
		rec.state = pStateFailed
		rec.mu.Unlock()
		_ = k.callLifecycle(ctx, rec.info.name, "Stop", func(ctx context.Context) error {
			return rec.plugin.Stop(ctx)
		})
		rec.cleanup(k)
		return err
	}
	rec.mu.Lock()
	rec.state = pStateInitialised
	rec.mu.Unlock()
	return nil
}

func (k *Kernel) startRecord(ctx context.Context, rec *pluginRecord) error {
	err := k.callLifecycle(ctx, rec.info.name, "Start", func(ctx context.Context) error {
		return rec.plugin.Start(ctx)
	})
	if err != nil {
		rec.mu.Lock()
		rec.state = pStateFailed
		rec.mu.Unlock()
		return err
	}
	rec.mu.Lock()
	rec.state = pStateStarted
	rec.mu.Unlock()
	return nil
}

// stopRecord Stops one record and cleans up its provides,
// subscriptions, and facade regardless of Stop's outcome.
func (k *Kernel) stopRecord(ctx context.Context, rec *pluginRecord) error {
	err := k.callLifecycle(ctx, rec.info.name, "Stop", func(ctx context.Context) error {
		return rec.plugin.Stop(ctx)
	})
	rec.cleanup(k)
	rec.mu.Lock()
	if err != nil {
		rec.state = pStateFailed
	} else {
		rec.state = pStateStopped
	}
	rec.mu.Unlock()
	return err
}

// startSet Inits then Starts records in order. On any failure it
// rolls back: every record it touched (including the failing one) is
// Stopped in reverse order and cleaned up, so a failed boot/reload
// leaves nothing running, provided, or subscribed from the set.
func (k *Kernel) startSet(ctx context.Context, records []*pluginRecord) error {
	var initialised []*pluginRecord
	rollback := func(cause error) error {
		var errs []error
		for i := len(initialised) - 1; i >= 0; i-- {
			if err := k.stopRecord(ctx, initialised[i]); err != nil {
				errs = append(errs, fmt.Errorf("rollback stop %q: %w", initialised[i].info.name, err))
			}
		}
		if len(errs) > 0 {
			return errors.Join(append([]error{cause}, errs...)...)
		}
		return cause
	}
	for _, rec := range records {
		if err := k.initRecord(ctx, rec); err != nil {
			return rollback(fmt.Errorf("kernel: init %q: %w", rec.info.name, err))
		}
		initialised = append(initialised, rec)
	}
	for _, rec := range records {
		if err := k.startRecord(ctx, rec); err != nil {
			return rollback(fmt.Errorf("kernel: start %q: %w", rec.info.name, err))
		}
	}
	return nil
}

// stopSet Stops records in reverse order, continuing past errors.
func (k *Kernel) stopSet(ctx context.Context, records []*pluginRecord) error {
	var errs []error
	for i := len(records) - 1; i >= 0; i-- {
		if err := k.stopRecord(ctx, records[i]); err != nil {
			k.log.Error("plugin stop failed", "plugin", records[i].info.name, "err", err)
			errs = append(errs, fmt.Errorf("kernel: stop %q: %w", records[i].info.name, err))
		}
	}
	return errors.Join(errs...)
}

// --- Boot ---

// Boot boots the enabled subset of all (explicit instances). Boot is
// all-or-nothing: on Init/Start failure every plugin it touched is
// Stopped, unprovided, and unsubscribed before Boot returns, and the
// kernel returns to the new state so the caller may fix the manifest
// and retry. A second Boot, or Boot after Shutdown, is an error.
func (k *Kernel) Boot(ctx context.Context, all []api.Plugin, enabled map[string]bool) error {
	infos, err := k.infosForInstances(all)
	if err != nil {
		return err
	}
	return k.boot(ctx, infos, enabled)
}

// BootRegistered boots the manifest's enabled plugins from the
// descriptor registry (global self-registration + WithDescriptors),
// constructing instances via descriptor factories. This is the
// blank-import path: no central plugin list.
func (k *Kernel) BootRegistered(ctx context.Context) error {
	k.mu.RLock()
	manifest := k.manifest
	k.mu.RUnlock()
	enabledRaw := manifest.Enabled()
	// Canonicalise first so factories see canonical enabled names.
	descriptors := k.Descriptors()
	alias := make(map[string]string)
	for _, d := range descriptors {
		for _, a := range d.Aliases {
			alias[a] = d.Name
		}
	}
	enabled := make(map[string]bool, len(enabledRaw))
	for name := range enabledRaw {
		if canonical, ok := alias[name]; ok {
			enabled[canonical] = true
		} else {
			enabled[name] = true
		}
	}
	infos, err := k.infosFromFactories(enabled)
	if err != nil {
		return err
	}
	return k.boot(ctx, infos, enabled)
}

// infosFromFactories constructs candidate instances for the enabled
// plugins from registered descriptor factories.
func (k *Kernel) infosFromFactories(enabled map[string]bool) ([]*pluginInfo, error) {
	var infos []*pluginInfo
	for _, d := range k.Descriptors() {
		if !enabled[d.Name] {
			continue
		}
		if d.Factory == nil {
			return nil, fmt.Errorf("kernel: plugin %q is enabled but its descriptor has no Factory (register one, or Boot with explicit instances)", d.Name)
		}
		instance, err := callFactory(d, enabled)
		if err != nil {
			return nil, err
		}
		info, err := k.infoForInstance(instance)
		if err != nil {
			return nil, err
		}
		infos = append(infos, info)
	}
	// Enabled names with no descriptor at all are caught by
	// canonicalEnabled against the universe; surface them here too
	// for a clearer message when the registry is empty.
	return infos, nil
}

func callFactory(d api.Descriptor, enabled map[string]bool) (instance api.Plugin, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("kernel: plugin %q factory panicked: %v", d.Name, r)
		}
	}()
	instance, err = d.Factory(enabled)
	if err != nil {
		return nil, fmt.Errorf("kernel: plugin %q factory: %w", d.Name, err)
	}
	if instance == nil {
		return nil, fmt.Errorf("kernel: plugin %q factory returned nil", d.Name)
	}
	return instance, nil
}

func (k *Kernel) infosForInstances(all []api.Plugin) ([]*pluginInfo, error) {
	infos := make([]*pluginInfo, 0, len(all))
	for _, p := range all {
		info, err := k.infoForInstance(p)
		if err != nil {
			return nil, err
		}
		infos = append(infos, info)
	}
	return infos, nil
}

func (k *Kernel) boot(ctx context.Context, candidates []*pluginInfo, enabledRaw map[string]bool) error {
	k.lifecycleMu.Lock()
	defer k.lifecycleMu.Unlock()

	k.mu.RLock()
	state := k.state
	manifest := k.manifest
	k.mu.RUnlock()
	if state != stateNew {
		return fmt.Errorf("kernel: Boot called in state %q (a kernel boots once; create a new Kernel to boot again)", state)
	}

	u, err := k.buildUniverse(candidates)
	if err != nil {
		return err
	}
	enabled, err := k.canonicalEnabled(u, manifest, enabledRaw)
	if err != nil {
		return err
	}
	if err := k.validateConfigs(u, manifest, enabled); err != nil {
		return err
	}
	order, err := resolveOrder(u, enabled)
	if err != nil {
		return err
	}
	byName := make(map[string]*pluginInfo, len(candidates))
	for _, info := range candidates {
		byName[info.name] = info
	}
	var records []*pluginRecord
	for _, name := range order {
		info := byName[name]
		if info == nil || info.instance == nil {
			return fmt.Errorf("kernel: plugin %q is enabled but no instance was supplied", name)
		}
		records = append(records, k.newRecord(info, u, enabled))
	}

	k.setState(stateBooting)
	k.mu.Lock()
	k.universe = u
	k.mu.Unlock()
	if err := k.startSet(ctx, records); err != nil {
		k.setState(stateNew)
		return err
	}
	k.mu.Lock()
	k.records = make(map[string]*pluginRecord, len(records))
	for _, rec := range records {
		k.records[rec.info.name] = rec
	}
	k.order = order
	k.state = stateRunning
	k.mu.Unlock()
	k.log.Info("kernel booted", "plugins", len(order))
	return nil
}

// Shutdown stops every running plugin in reverse dependency order,
// unproviding/unsubscribing each. It is idempotent, safe to call
// concurrently with Reload (serialised), and after a failed boot it
// is a no-op because boot already rolled back.
func (k *Kernel) Shutdown(ctx context.Context) error {
	k.lifecycleMu.Lock()
	defer k.lifecycleMu.Unlock()

	k.mu.Lock()
	state := k.state
	order := append([]string{}, k.order...)
	records := k.records
	if state == stateRunning || state == stateFailed {
		k.state = stateShuttingDown
	}
	k.mu.Unlock()

	switch state {
	case stateNew, stateStopped:
		k.setState(stateStopped)
		return nil
	case stateRunning, stateFailed:
	default:
		return fmt.Errorf("kernel: Shutdown called in state %q", state)
	}

	var toStop []*pluginRecord
	for _, name := range order {
		if rec := records[name]; rec != nil {
			toStop = append(toStop, rec)
		}
	}
	err := k.stopSet(ctx, toStop)
	k.mu.Lock()
	k.records = make(map[string]*pluginRecord)
	k.order = nil
	k.state = stateStopped
	k.mu.Unlock()
	if err != nil {
		return err
	}
	k.log.Info("kernel stopped")
	return nil
}

// sameInstance reports whether two plugin values are the identical
// object (pointer-like kinds only).
func sameInstance(a, b api.Plugin) bool {
	if a == nil || b == nil {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Kind() != vb.Kind() {
		return false
	}
	switch va.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return va.Pointer() == vb.Pointer()
	}
	return false
}
