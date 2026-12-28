// Command kernel_reload demonstrates descriptor-based plugin boot,
// strict plugin-scoped configuration, typed service lookup, and atomic
// reload using fresh instances from plugin factories.
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/kernel"
)

type greeting interface{ Message() string }

type greeter struct{ message string }

func (g *greeter) Message() string { return g.message }

type greeterPlugin struct{ message string }

func (*greeterPlugin) Name() string           { return "greeter" }
func (*greeterPlugin) Version() string        { return "1.0.0" }
func (*greeterPlugin) Dependencies() []string { return nil }
func (p *greeterPlugin) Init(_ context.Context, k api.Kernel) error {
	p.message = k.Config().Scoped("greeter").String("message", "hello")
	return k.Registry().Provide("greeting", &greeter{message: p.message})
}
func (*greeterPlugin) Start(context.Context) error { return nil }
func (*greeterPlugin) Stop(context.Context) error  { return nil }
func (*greeterPlugin) Health() api.Health          { return api.Health{Status: "ok"} }

func main() {
	ctx := context.Background()
	descriptor := api.Descriptor{
		Name: "greeter", Version: "1.0.0", APIVersion: api.PluginAPIVersion,
		Description: "A tiny example plugin configured by its own manifest block.",
		Provides:    []api.ServiceDescriptor{{Name: "greeting", Version: "1.0.0"}},
		ConfigSchema: &api.ConfigSchema{Fields: map[string]api.ConfigField{
			"message": {Type: api.ConfigString, Required: true},
		}},
		Factory: func(map[string]bool) (api.Plugin, error) { return &greeterPlugin{}, nil },
	}
	manifest := kernel.Manifest{Plugins: []kernel.PluginSpec{{
		Name: "greeter", Enabled: true, Config: map[string]any{"message": "hello from boot"},
	}}}
	k := kernel.New(manifest, kernel.WithDescriptors(descriptor))
	must(k.BootRegistered(ctx))
	defer func() { must(k.Shutdown(ctx)) }()

	show := func(label string) {
		g, ok := api.LookupAs[greeting](k.Registry(), "greeting")
		if !ok {
			log.Fatal("greeting service missing or has the wrong type")
		}
		fmt.Printf("%s: %s\n", label, g.Message())
	}
	show("initial instance")

	updated := kernel.Manifest{Plugins: []kernel.PluginSpec{{
		Name: "greeter", Enabled: true, Config: map[string]any{"message": "hello after reload"},
	}}}
	must(k.ReloadRegistered(ctx, updated))
	show("reloaded instance")

	// The descriptor schema rejects unknown keys before the running plugin
	// is touched. A failed reload leaves the prior configuration active.
	invalid := kernel.Manifest{Plugins: []kernel.PluginSpec{{
		Name: "greeter", Enabled: true, Config: map[string]any{
			"message": "this must not apply", "messsage": "typo",
		},
	}}}
	if err := k.ReloadRegistered(ctx, invalid); err != nil {
		fmt.Printf("invalid reload rejected: %v\n", err)
	}
	show("still running after rejected reload")
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
