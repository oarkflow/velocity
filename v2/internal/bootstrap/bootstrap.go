// Package bootstrap registers the built-in Velocity plugins with the
// kernel's descriptor registry (init() below) so velocityd/velocity
// boot via kernel.BootRegistered — the same blank-import
// self-registration path third-party plugins use. There is no
// hardcoded plugin list to edit anymore: adding a plugin to the
// shipped binaries is one blank import in cmd/velocityd (and
// cmd/velocity) of a package that calls kernel.RegisterDescriptor,
// or one RegisterDescriptor call here for a built-in.
//
// AllPlugins remains as a compatibility shim for embedders/tests
// that boot with explicit instances.
package bootstrap

import (
	"sort"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/kernel"
)

func init() {
	for _, d := range descriptors() {
		kernel.RegisterDescriptor(d)
	}
}

// RegisterDescriptor registers an additional plugin descriptor with
// the kernel registry (passthrough for integrator wiring).
func RegisterDescriptor(d api.Descriptor) { kernel.RegisterDescriptor(d) }

// Descriptors returns every registered plugin descriptor, sorted.
func Descriptors() []api.Descriptor { return kernel.RegisteredDescriptors() }

// AllPlugins constructs every registered plugin (compatibility shim;
// prefer kernel.BootRegistered). Only plugins enabled in the manifest
// are booted by the kernel — constructing an instance does not start
// it. Dependency names that depend on the manifest (which storage /
// crypto backend is enabled) are resolved from the manifest, exactly
// as the descriptor factories do.
func AllPlugins(manifest kernel.Manifest) []api.Plugin {
	enabled := canonicalEnabled(manifest)
	var plugins []api.Plugin
	for _, d := range kernel.RegisteredDescriptors() {
		if d.Factory == nil {
			continue
		}
		p, err := d.Factory(enabled)
		if err != nil || p == nil {
			continue
		}
		plugins = append(plugins, p)
	}
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].Name() < plugins[j].Name() })
	return plugins
}

// canonicalEnabled maps manifest enabled names through descriptor
// aliases (e.g. "auth-mfa" -> "mfa").
func canonicalEnabled(manifest kernel.Manifest) map[string]bool {
	alias := make(map[string]string)
	for _, d := range kernel.RegisteredDescriptors() {
		for _, a := range d.Aliases {
			alias[a] = d.Name
		}
	}
	out := make(map[string]bool)
	for name := range manifest.Enabled() {
		if canonical, ok := alias[name]; ok {
			out[canonical] = true
		} else {
			out[name] = true
		}
	}
	return out
}

// resolveDep picks preferred if enabled, else alternate if enabled,
// else preferred (Boot's dependency error then explains clearly).
func resolveDep(enabled map[string]bool, preferred, alternate string) string {
	if enabled[preferred] {
		return preferred
	}
	if enabled[alternate] {
		return alternate
	}
	return preferred
}

func storageDep(enabled map[string]bool) string {
	return resolveDep(enabled, "storage-lsm", "storage-mem")
}

func cryptoDep(enabled map[string]bool) string {
	return resolveDep(enabled, "crypto-xchacha", "crypto-fips")
}

// optionalDep returns name if enabled, "" otherwise — for
// constructors that treat a non-empty dep as a hard requirement.
func optionalDep(enabled map[string]bool, name string) string {
	if enabled[name] {
		return name
	}
	return ""
}

// factory adapts a plain constructor to api.PluginFactory.
func factory(ctor func(enabled map[string]bool) api.Plugin) api.PluginFactory {
	return func(enabled map[string]bool) (api.Plugin, error) {
		return ctor(enabled), nil
	}
}

// schema builds a strict ConfigSchema from "key:type" pairs.
// Types: string, int, float, bool, duration, list, map, any.
func schema(pairs ...string) *api.ConfigSchema {
	s := &api.ConfigSchema{Fields: make(map[string]api.ConfigField, len(pairs))}
	for _, pair := range pairs {
		for i := 0; i < len(pair); i++ {
			if pair[i] == ':' {
				s.Fields[pair[:i]] = api.ConfigField{Type: api.ConfigFieldType(pair[i+1:])}
				break
			}
		}
	}
	return s
}

func provides(names ...string) []api.ServiceDescriptor {
	out := make([]api.ServiceDescriptor, len(names))
	for i, name := range names {
		out[i] = api.ServiceDescriptor{Name: name}
	}
	return out
}
