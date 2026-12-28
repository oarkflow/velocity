package kernel

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/oarkflow/velocity/v2/api"
)

// Global descriptor registry: the self-registration point that
// replaces the hardcoded bootstrap list. A plugin package makes
// itself available to registry-booted kernels with a blank import:
//
//	package myplugin
//	func init() {
//		kernel.RegisterDescriptor(api.Descriptor{
//			Name: "myplugin", Version: "1.0.0", APIVersion: api.PluginAPIVersion,
//			Provides: []api.ServiceDescriptor{{Name: "myservice"}},
//			Factory: func(map[string]bool) (api.Plugin, error) { return New(), nil },
//		})
//	}
//
// then in main:  _ "example.com/myplugin"
//
// internal/bootstrap registers the built-in plugins the same way, so
// built-in and third-party plugins go through one path.
var (
	globalMu          sync.RWMutex
	globalDescriptors = make(map[string]api.Descriptor) // canonical name -> descriptor
	globalAliases     = make(map[string]string)         // alias -> canonical name
)

// RegisterDescriptor registers d in the global registry. It panics on
// an invalid or duplicate descriptor: registration happens in init(),
// where a loud startup failure beats a silently shadowed plugin.
func RegisterDescriptor(d api.Descriptor) {
	if err := registerDescriptor(d); err != nil {
		panic(err)
	}
}

func registerDescriptor(d api.Descriptor) error {
	if err := validateDescriptor(d); err != nil {
		return err
	}
	globalMu.Lock()
	defer globalMu.Unlock()
	if _, exists := globalDescriptors[d.Name]; exists {
		return fmt.Errorf("kernel: plugin %q already registered", d.Name)
	}
	if owner, exists := globalAliases[d.Name]; exists {
		return fmt.Errorf("kernel: plugin name %q collides with an alias of %q", d.Name, owner)
	}
	for _, alias := range d.Aliases {
		if _, exists := globalDescriptors[alias]; exists {
			return fmt.Errorf("kernel: alias %q of plugin %q collides with a registered plugin", alias, d.Name)
		}
		if owner, exists := globalAliases[alias]; exists && owner != d.Name {
			return fmt.Errorf("kernel: alias %q of plugin %q already aliases %q", alias, d.Name, owner)
		}
	}
	globalDescriptors[d.Name] = d
	for _, alias := range d.Aliases {
		globalAliases[alias] = d.Name
	}
	return nil
}

// RegisteredDescriptors returns every globally registered descriptor,
// sorted by name.
func RegisteredDescriptors() []api.Descriptor {
	globalMu.RLock()
	defer globalMu.RUnlock()
	out := make([]api.Descriptor, 0, len(globalDescriptors))
	for _, d := range globalDescriptors {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LookupDescriptor returns the descriptor registered under name
// (canonical or alias).
func LookupDescriptor(name string) (api.Descriptor, bool) {
	globalMu.RLock()
	defer globalMu.RUnlock()
	if d, ok := globalDescriptors[name]; ok {
		return d, true
	}
	if canonical, ok := globalAliases[name]; ok {
		d, ok := globalDescriptors[canonical]
		return d, ok
	}
	return api.Descriptor{}, false
}

func validateDescriptor(d api.Descriptor) error {
	if strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("kernel: descriptor with empty Name")
	}
	if d.Version != "" {
		if _, ok := parseVersion(d.Version); !ok {
			return fmt.Errorf("kernel: plugin %q descriptor Version %q is not a version (want x.y[.z])", d.Name, d.Version)
		}
	}
	if d.APIVersion != "" {
		if err := checkAPIVersion(d.Name, d.APIVersion); err != nil {
			return err
		}
	}
	for _, svc := range d.Provides {
		if strings.TrimSpace(svc.Name) == "" {
			return fmt.Errorf("kernel: plugin %q descriptor provides a service with empty name", d.Name)
		}
		if svc.Version != "" {
			if _, ok := parseVersion(svc.Version); !ok {
				return fmt.Errorf("kernel: plugin %q service %q Version %q is not a version (want x.y[.z])", d.Name, svc.Name, svc.Version)
			}
		}
	}
	return nil
}

func checkAPIVersion(plugin, apiVersion string) error {
	got, ok := parseVersion(apiVersion)
	if !ok {
		return fmt.Errorf("kernel: plugin %q APIVersion %q is not a version (want x.y)", plugin, apiVersion)
	}
	want, _ := parseVersion(api.PluginAPIVersion)
	if got[0] != want[0] {
		return fmt.Errorf("kernel: plugin %q was built for plugin API %s, this kernel implements %s", plugin, apiVersion, api.PluginAPIVersion)
	}
	return nil
}

// parseVersion parses "x[.y[.z]]" (optional leading "v", optional
// "-suffix" ignored) into [major, minor, patch].
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	if v == "" {
		return out, false
	}
	parts := strings.Split(v, ".")
	if len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" {
			return out, false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return out, false
			}
			n = n*10 + int(c-'0')
		}
		out[i] = n
	}
	return out, true
}

func compareVersions(a, b string) int {
	av, _ := parseVersion(a)
	bv, _ := parseVersion(b)
	for i := 0; i < 3; i++ {
		if av[i] != bv[i] {
			if av[i] < bv[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
