package kernel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
)

// --- boot rollback (K1) ---

type rollbackPlugin struct {
	name      string
	deps      []string
	failInit  bool
	failStart bool
	events    *atomic.Int32
	stops     *atomic.Int32
}

func (p *rollbackPlugin) Name() string           { return p.name }
func (p *rollbackPlugin) Version() string        { return "1.0.0" }
func (p *rollbackPlugin) Dependencies() []string { return p.deps }
func (p *rollbackPlugin) Init(_ context.Context, k api.Kernel) error {
	if err := k.Registry().Provide(p.name, p); err != nil {
		return err
	}
	k.Events().Subscribe("test.topic", func(context.Context, api.Event) { p.events.Add(1) })
	if p.failInit {
		return errors.New("init boom")
	}
	return nil
}
func (p *rollbackPlugin) Start(context.Context) error {
	if p.failStart {
		return errors.New("start boom")
	}
	return nil
}
func (p *rollbackPlugin) Stop(context.Context) error { p.stops.Add(1); return nil }
func (p *rollbackPlugin) Health() api.Health         { return api.Health{Status: "ok"} }

func TestBoot_InitFailureRollsBack(t *testing.T) {
	var events, stops atomic.Int32
	a := &rollbackPlugin{name: "a", events: &events, stops: &stops}
	b := &rollbackPlugin{name: "b", deps: []string{"a"}, failInit: true, events: &events, stops: &stops}
	m := manifestFor(spec("a", true, nil), spec("b", true, nil))
	k := New(m)
	if err := k.Boot(context.Background(), []api.Plugin{a, b}, m.Enabled()); err == nil {
		t.Fatal("expected boot failure")
	}
	if stops.Load() != 2 {
		t.Fatalf("rollback must Stop both touched plugins, stops=%d", stops.Load())
	}
	if _, ok := k.Registry().Lookup("a"); ok {
		t.Fatal("service a still provided after rollback")
	}
	k.Events().Publish(context.Background(), api.Event{Topic: "test.topic", Source: "host"})
	if events.Load() != 0 {
		t.Fatalf("subscription survived rollback: events=%d", events.Load())
	}
	if k.State() != "new" {
		t.Fatalf("state after failed boot = %q, want new (retryable)", k.State())
	}
	// Retry with the failure fixed must work on the same kernel.
	b.failInit = false
	a2 := &rollbackPlugin{name: "a", events: &events, stops: &stops}
	b2 := &rollbackPlugin{name: "b", deps: []string{"a"}, events: &events, stops: &stops}
	if err := k.Boot(context.Background(), []api.Plugin{a2, b2}, m.Enabled()); err != nil {
		t.Fatalf("retry boot: %v", err)
	}
	if err := k.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestBoot_StartFailureRollsBack(t *testing.T) {
	var events, stops atomic.Int32
	a := &rollbackPlugin{name: "a", events: &events, stops: &stops}
	b := &rollbackPlugin{name: "b", deps: []string{"a"}, failStart: true, events: &events, stops: &stops}
	m := manifestFor(spec("a", true, nil), spec("b", true, nil))
	k := New(m)
	if err := k.Boot(context.Background(), []api.Plugin{a, b}, m.Enabled()); err == nil {
		t.Fatal("expected boot failure")
	}
	if stops.Load() != 2 {
		t.Fatalf("stops=%d, want 2", stops.Load())
	}
	if _, ok := k.Registry().Lookup("b"); ok {
		t.Fatal("service b still provided after rollback")
	}
}

func TestBoot_ZeroPluginsRefusedUnlessAllowed(t *testing.T) {
	k := New(Manifest{})
	if err := k.Boot(context.Background(), nil, nil); err == nil {
		t.Fatal("zero-plugin boot must be refused")
	}
	k2 := New(Manifest{}, WithAllowEmpty(true))
	if err := k2.Boot(context.Background(), nil, nil); err != nil {
		t.Fatalf("WithAllowEmpty boot: %v", err)
	}
	_ = k2.Shutdown(context.Background())
}

func TestBoot_UnknownManifestPluginRefused(t *testing.T) {
	a := &stubPlugin{name: "a"}
	m := manifestFor(spec("a", true, nil), spec("typo-plugin", false, nil))
	k := New(m)
	if err := k.Boot(context.Background(), []api.Plugin{a}, m.Enabled()); err == nil {
		t.Fatal("unknown manifest plugin must be a boot error")
	}
}

// --- state machine (K6) ---

func TestStateMachine(t *testing.T) {
	a := &stubPlugin{name: "a"}
	m := manifestFor(spec("a", true, nil))
	k := New(m)
	if err := k.Reload(context.Background(), m, []api.Plugin{a}); err == nil {
		t.Fatal("Reload before Boot must fail")
	}
	if err := k.Boot(context.Background(), []api.Plugin{a}, m.Enabled()); err != nil {
		t.Fatal(err)
	}
	if err := k.Boot(context.Background(), []api.Plugin{a}, m.Enabled()); err == nil {
		t.Fatal("second Boot must fail")
	}
	if err := k.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := k.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown must be a no-op: %v", err)
	}
	if err := k.Reload(context.Background(), m, []api.Plugin{a}); err == nil {
		t.Fatal("Reload after Shutdown must fail")
	}
	if err := k.Boot(context.Background(), []api.Plugin{a}, m.Enabled()); err == nil {
		t.Fatal("Boot after Shutdown must fail")
	}
}

// Reload racing Shutdown must serialise, never corrupt (run with -race).
func TestReloadShutdownRace(t *testing.T) {
	for range 20 {
		a := &stubPlugin{name: "a"}
		b := &stubPlugin{name: "b"}
		m1 := manifestFor(spec("a", true, nil))
		m2 := manifestFor(spec("a", true, nil), spec("b", true, nil))
		k := New(m1)
		if err := k.Boot(context.Background(), []api.Plugin{a, b}, m1.Enabled()); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _ = k.Reload(context.Background(), m2, []api.Plugin{a, b}) }()
		go func() { defer wg.Done(); _ = k.Shutdown(context.Background()) }()
		go func() { defer wg.Done(); _ = k.Health() }()
		wg.Wait()
		_ = k.Shutdown(context.Background())
	}
}

// --- reload instance identity (K2) ---

// Production wiring passes FRESH instances on every reload; untouched
// plugins must keep their running instances.
func TestReload_FreshInstancesDoNotSwapUntouched(t *testing.T) {
	a1 := &stubPlugin{name: "a"}
	b1 := &stubPlugin{name: "b"}
	m1 := manifestFor(spec("a", true, nil), spec("b", true, nil))
	k := New(m1)
	if err := k.Boot(context.Background(), []api.Plugin{a1, b1}, m1.Enabled()); err != nil {
		t.Fatal(err)
	}
	// Fresh instances, only b's config changes.
	a2 := &stubPlugin{name: "a"}
	b2 := &stubPlugin{name: "b"}
	m2 := manifestFor(spec("a", true, nil), spec("b", true, map[string]any{"x": "1"}))
	if err := k.Reload(context.Background(), m2, []api.Plugin{a2, b2}); err != nil {
		t.Fatal(err)
	}
	if a2.initCount != 0 || a1.stopCount != 0 {
		t.Fatalf("untouched a was swapped/stopped: a2.init=%d a1.stop=%d", a2.initCount, a1.stopCount)
	}
	if b1.stopCount != 1 || b2.initCount != 1 {
		t.Fatalf("changed b not cycled to fresh instance: b1.stop=%d b2.init=%d", b1.stopCount, b2.initCount)
	}
	if err := k.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a1.stopCount != 1 {
		t.Fatalf("Shutdown must stop the RUNNING a instance, a1.stop=%d a2.stop=%d", a1.stopCount, a2.stopCount)
	}
}

// --- atomic reload (K3) ---

func TestReload_InitFailureRollsBackToOldConfig(t *testing.T) {
	a := &stubPlugin{name: "a"}
	leaf := &stubPlugin{name: "leaf"}
	m1 := manifestFor(spec("a", true, nil), spec("leaf", true, map[string]any{"x": "1"}))
	k := New(m1)
	if err := k.Boot(context.Background(), []api.Plugin{a, leaf}, m1.Enabled()); err != nil {
		t.Fatal(err)
	}
	badLeaf := &stubPlugin{name: "leaf", failInit: true}
	m2 := manifestFor(spec("a", true, nil), spec("leaf", true, map[string]any{"x": "2"}))
	err := k.Reload(context.Background(), m2, []api.Plugin{&stubPlugin{name: "a"}, badLeaf})
	if err == nil {
		t.Fatal("expected reload failure")
	}
	if k.State() != "running" {
		t.Fatalf("state=%q want running after rollback", k.State())
	}
	if _, ok := k.Health()["leaf"]; !ok {
		t.Fatal("leaf missing after rollback")
	}
	if _, ok := k.Registry().Lookup("leaf"); !ok {
		t.Fatal("leaf service missing after rollback")
	}
	if got := k.Manifest().Plugins[1].Config["x"]; got != "1" {
		t.Fatalf("manifest not restored: x=%v", got)
	}
	_ = k.Shutdown(context.Background())
}

// --- optional dependencies (K4) ---

// Disabling an optional provider while its consumer stays enabled
// must work and rebind the consumer (auth-jwt off, web on).
func TestReload_DisableOptionalProviderRebindsConsumer(t *testing.T) {
	auth := &stubPlugin{name: "auth"}
	web := &stubPlugin{name: "web", optDeps: []string{"auth"}}
	m1 := manifestFor(spec("auth", true, nil), spec("web", true, nil))
	k := New(m1)
	if err := k.Boot(context.Background(), []api.Plugin{auth, web}, m1.Enabled()); err != nil {
		t.Fatal(err)
	}
	m2 := manifestFor(spec("auth", false, nil), spec("web", true, nil))
	if err := k.Reload(context.Background(), m2, []api.Plugin{auth, web}); err != nil {
		t.Fatalf("disabling optional provider must not be refused: %v", err)
	}
	if auth.stopCount != 1 {
		t.Fatalf("auth not stopped: %d", auth.stopCount)
	}
	if web.initCount != 2 {
		t.Fatalf("web must re-Init to rebind without auth: init=%d", web.initCount)
	}
	_ = k.Shutdown(context.Background())
}

// Enabling an optional provider later must re-Init its consumers.
func TestReload_EnableOptionalProviderRebindsConsumer(t *testing.T) {
	auth := &stubPlugin{name: "auth"}
	web := &stubPlugin{name: "web", optDeps: []string{"auth"}}
	m1 := manifestFor(spec("web", true, nil))
	k := New(m1)
	if err := k.Boot(context.Background(), []api.Plugin{auth, web}, m1.Enabled()); err != nil {
		t.Fatal(err)
	}
	m2 := manifestFor(spec("auth", true, nil), spec("web", true, nil))
	if err := k.Reload(context.Background(), m2, []api.Plugin{auth, web}); err != nil {
		t.Fatal(err)
	}
	if auth.initCount != 1 || web.initCount != 2 {
		t.Fatalf("late provider must rebind consumer: auth.init=%d web.init=%d", auth.initCount, web.initCount)
	}
	_ = k.Shutdown(context.Background())
}

// Storage-backend swap: consumer's dependency name changes, so it
// cycles even though its own config is unchanged.
func TestReload_DependencySwapCyclesConsumer(t *testing.T) {
	lsm := &stubPlugin{name: "storage-lsm"}
	mem := &stubPlugin{name: "storage-mem"}
	kv1 := &stubPlugin{name: "kv", deps: []string{"storage-lsm"}}
	m1 := manifestFor(spec("storage-lsm", true, nil), spec("kv", true, nil))
	k := New(m1)
	if err := k.Boot(context.Background(), []api.Plugin{lsm, mem, kv1}, m1.Enabled()); err != nil {
		t.Fatal(err)
	}
	kv2 := &stubPlugin{name: "kv", deps: []string{"storage-mem"}}
	m2 := manifestFor(spec("storage-mem", true, nil), spec("kv", true, nil))
	if err := k.Reload(context.Background(), m2, []api.Plugin{lsm, mem, kv2}); err != nil {
		t.Fatal(err)
	}
	if kv1.stopCount != 1 || kv2.initCount != 1 {
		t.Fatalf("kv must cycle on backend swap: kv1.stop=%d kv2.init=%d", kv1.stopCount, kv2.initCount)
	}
	_ = k.Shutdown(context.Background())
}

// --- subscriptions tracked (K5) ---

func TestReload_SubscriptionsDoNotDuplicate(t *testing.T) {
	var events atomic.Int32
	observer := &rollbackPlugin{name: "observer", events: &events, stops: &atomic.Int32{}}
	m1 := manifestFor(spec("observer", true, map[string]any{"x": "1"}))
	k := New(m1)
	if err := k.Boot(context.Background(), []api.Plugin{observer}, m1.Enabled()); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 4; i++ {
		m := manifestFor(spec("observer", true, map[string]any{"x": fmt.Sprint(i)}))
		if err := k.Reload(context.Background(), m, []api.Plugin{observer}); err != nil {
			t.Fatal(err)
		}
	}
	k.Events().Publish(context.Background(), api.Event{Topic: "test.topic", Source: "host"})
	if events.Load() != 1 {
		t.Fatalf("handler delivered %d times after reload cycles, want 1", events.Load())
	}
	_ = k.Shutdown(context.Background())
	k.Events().Publish(context.Background(), api.Event{Topic: "test.topic", Source: "host"})
	if events.Load() != 1 {
		t.Fatalf("handler delivered after shutdown: %d", events.Load())
	}
}

// --- capability facade (K7) ---

type nosyPlugin struct {
	name    string
	facade  api.Kernel
	results map[string]bool
}

func (p *nosyPlugin) Name() string           { return p.name }
func (p *nosyPlugin) Version() string        { return "1.0.0" }
func (p *nosyPlugin) Dependencies() []string { return nil }
func (p *nosyPlugin) Init(_ context.Context, k api.Kernel) error {
	p.facade = k
	p.results = make(map[string]bool)
	_, p.results["lookup-secret"] = k.Registry().Lookup("secret")
	func() {
		defer func() { p.results["config-other-panics"] = recover() != nil }()
		_ = k.Config().Scoped("auth-jwt").String("secret", "")
	}()
	p.results["own-config"] = k.Config().Scoped(p.name).String("mine", "") == "yes"
	return k.Registry().Provide(p.name, p)
}
func (p *nosyPlugin) Start(context.Context) error { return nil }
func (p *nosyPlugin) Stop(context.Context) error  { return nil }
func (p *nosyPlugin) Health() api.Health          { return api.Health{Status: "ok"} }
func (p *nosyPlugin) Descriptor() api.Descriptor {
	return api.Descriptor{Name: p.name, Provides: []api.ServiceDescriptor{{Name: p.name}}}
}

func TestFacade_CapabilityScopedAndInvalidatedOnStop(t *testing.T) {
	secret := &stubPlugin{name: "secret"}
	nosy := &nosyPlugin{name: "nosy"}
	m := manifestFor(
		spec("secret", true, nil),
		spec("nosy", true, map[string]any{"mine": "yes"}),
		spec("auth-jwt", false, map[string]any{"secret": "hunter2"}),
	)
	k := New(m, WithAllowUnknownManifestPlugins(true))
	if err := k.Boot(context.Background(), []api.Plugin{secret, nosy}, m.Enabled()); err != nil {
		t.Fatal(err)
	}
	if nosy.results["lookup-secret"] {
		t.Fatal("undeclared service lookup must be refused")
	}
	if !nosy.results["config-other-panics"] {
		t.Fatal("reading another plugin's config must panic")
	}
	if !nosy.results["own-config"] {
		t.Fatal("own config must be readable")
	}
	// Event source authentication: forged Source is overwritten.
	var gotSource atomic.Value
	k.Events().Subscribe("t", func(_ context.Context, ev api.Event) { gotSource.Store(ev.Source) })
	nosy.facade.Events().Publish(context.Background(), api.Event{Topic: "t", Source: "auth-jwt"})
	if gotSource.Load() != "nosy" {
		t.Fatalf("event source = %v, want authenticated %q", gotSource.Load(), "nosy")
	}
	if err := k.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := nosy.facade.Registry().Lookup("nosy"); ok {
		t.Fatal("retained facade must be invalid after Stop")
	}
	if err := nosy.facade.Registry().Provide("evil", nosy); err == nil {
		t.Fatal("retained facade Provide after Stop must fail")
	}
}

// --- strict config schemas (K9) ---

type schemaPlugin struct{ stubPlugin }

func (p *schemaPlugin) Descriptor() api.Descriptor {
	return api.Descriptor{
		Name:     p.name,
		Provides: []api.ServiceDescriptor{{Name: p.name}},
		ConfigSchema: &api.ConfigSchema{Fields: map[string]api.ConfigField{
			"encrypt": {Type: api.ConfigBool},
			"addr":    {Type: api.ConfigString},
		}},
	}
}

func TestStrictConfig_WrongTypeAndUnknownKeyAreErrors(t *testing.T) {
	for name, cfg := range map[string]map[string]any{
		"wrong type":  {"encrypt": "true"},
		"unknown key": {"encrpyt": true},
	} {
		t.Run(name, func(t *testing.T) {
			p := &schemaPlugin{stubPlugin: stubPlugin{name: "p"}}
			m := manifestFor(spec("p", true, cfg))
			k := New(m)
			err := k.Boot(context.Background(), []api.Plugin{p}, m.Enabled())
			if err == nil {
				t.Fatalf("config %v must be a boot error", cfg)
			}
			if !strings.Contains(err.Error(), "p") {
				t.Fatalf("error should name the plugin: %v", err)
			}
		})
	}
	// _notes annotations are always allowed.
	p := &schemaPlugin{stubPlugin: stubPlugin{name: "p"}}
	m := manifestFor(spec("p", true, map[string]any{"_notes": "hi", "encrypt": true}))
	k := New(m)
	if err := k.Boot(context.Background(), []api.Plugin{p}, m.Enabled()); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	_ = k.Shutdown(context.Background())
}

// Loose map-shaped ConfigSchema() (operation plugin convention).
type looseSchemaPlugin struct{ stubPlugin }

func (p *looseSchemaPlugin) ConfigSchema() map[string]any {
	return map[string]any{"quota": "int"}
}

func TestStrictConfig_LooseSchemaShape(t *testing.T) {
	p := &looseSchemaPlugin{stubPlugin: stubPlugin{name: "p"}}
	m := manifestFor(spec("p", true, map[string]any{"quota": "lots"}))
	k := New(m)
	if err := k.Boot(context.Background(), []api.Plugin{p}, m.Enabled()); err == nil {
		t.Fatal("wrong-typed loose-schema config must error")
	}
}

// --- descriptor registry, versions, typed multi-provider ---

func TestRegistryBoot_SelfRegistrationAndVersionChecks(t *testing.T) {
	desc := api.Descriptor{
		Name:       "selfreg-test",
		Version:    "1.2.0",
		APIVersion: api.PluginAPIVersion,
		Provides:   []api.ServiceDescriptor{{Name: "selfreg-test"}},
		Factory: func(map[string]bool) (api.Plugin, error) {
			return &stubPlugin{name: "selfreg-test"}, nil
		},
	}
	// stubPlugin.Version() is 0.0.1, descriptor says 1.2.0: mismatch
	// must be caught. Use a matching stub via local descriptor first.
	m := manifestFor(spec("selfreg-test", true, nil))
	k := New(m, WithDescriptors(desc))
	if err := k.BootRegistered(context.Background()); err == nil {
		t.Fatal("descriptor/instance version mismatch must error")
	}
	desc.Version = "0.0.1"
	k2 := New(m, WithDescriptors(desc))
	if err := k2.BootRegistered(context.Background()); err != nil {
		t.Fatalf("registry boot: %v", err)
	}
	_ = k2.Shutdown(context.Background())

	// Incompatible API version refused at registration.
	defer func() {
		if recover() == nil {
			t.Fatal("incompatible APIVersion must panic at RegisterDescriptor")
		}
	}()
	RegisterDescriptor(api.Descriptor{Name: "bad-api-test", APIVersion: "99.0"})
}

func TestMultiProviderRegistry(t *testing.T) {
	k := New(Manifest{}, WithAllowEmpty(true))
	reg := k.Registry().(api.MultiProviderRegistry)
	if err := reg.Provide("auth", "primary"); err != nil {
		t.Fatal(err)
	}
	if err := reg.Provide("auth", "second-primary"); err == nil {
		t.Fatal("second primary Provide must error")
	}
	if err := reg.ProvideVersioned("auth", "2.0.0", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := reg.ProvideVersioned("auth", "1.5.0", "v15"); err != nil {
		t.Fatal(err)
	}
	if got := len(reg.LookupAll("auth")); got != 3 {
		t.Fatalf("LookupAll = %d providers, want 3", got)
	}
	if svc, ok := reg.LookupVersion("auth", ">=1.0.0"); !ok || svc != "v2" {
		t.Fatalf("LookupVersion >=1.0.0 = %v,%v want v2", svc, ok)
	}
	if svc, ok := reg.LookupVersion("auth", "1.5"); !ok || svc != "v15" {
		t.Fatalf("LookupVersion 1.5 = %v,%v want v15", svc, ok)
	}
	if _, ok := reg.LookupVersion("auth", "3"); ok {
		t.Fatal("LookupVersion 3 must not match")
	}
	if err := reg.Provide("", "x"); err == nil {
		t.Fatal("empty service name must error")
	}
	if err := reg.Provide("nil-svc", nil); err == nil {
		t.Fatal("nil service must error")
	}
	typed := api.LookupAllAs[string](k.Registry(), "auth")
	if len(typed) != 3 {
		t.Fatalf("LookupAllAs[string] = %v", typed)
	}
}

// Deterministic boot order for independent plugins.
func TestBootOrderDeterministic(t *testing.T) {
	names := []string{"zeta", "alpha", "mid", "beta"}
	for range 5 {
		var all []api.Plugin
		var specs []PluginSpec
		for _, n := range names {
			all = append(all, &stubPlugin{name: n})
			specs = append(specs, spec(n, true, nil))
		}
		m := manifestFor(specs...)
		k := New(m)
		if err := k.Boot(context.Background(), all, m.Enabled()); err != nil {
			t.Fatal(err)
		}
		want := []string{"alpha", "beta", "mid", "zeta"}
		for i, name := range want {
			if k.order[i] != name {
				t.Fatalf("order=%v want %v", k.order, want)
			}
		}
		_ = k.Shutdown(context.Background())
	}
}
