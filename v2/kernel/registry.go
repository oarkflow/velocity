package kernel

import (
	"fmt"
	"strings"
	"sync"

	"github.com/oarkflow/velocity/v2/api"
)

// registry is the typed multi-provider service directory. Each service
// name has one primary provider (what Lookup returns; Provide errors
// on a second primary, as before) plus any number of additional
// versioned providers (ProvideVersioned / LookupAll / LookupVersion).
// Every entry records which plugin provided it, so the kernel can
// enforce capability-scoped lookups and clean up exactly one plugin's
// services on stop/rollback.
type registry struct {
	mu      sync.RWMutex
	entries map[string][]api.ServiceEntry // name -> providers, primary first
	// resolveAlias maps a plugin name/alias to its primary service
	// name, so Lookup("auth-oidc") finds service "auth.oidc". Set by
	// the kernel; nil for a bare registry.
	resolveAlias func(name string) (string, bool)
}

func newRegistry() *registry {
	return &registry{entries: make(map[string][]api.ServiceEntry)}
}

// Provide registers the primary provider for name (host scope).
func (r *registry) Provide(name string, svc any) error {
	return r.provide("", name, "", svc, false)
}

// ProvideVersioned registers an additional provider for name. The
// first provider registered for a name is its primary.
func (r *registry) ProvideVersioned(name, version string, svc any) error {
	return r.provide("", name, version, svc, true)
}

func (r *registry) provide(provider, name, version string, svc any, multi bool) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("kernel: cannot provide a service with an empty name")
	}
	if svc == nil {
		return fmt.Errorf("kernel: cannot provide nil service %q", name)
	}
	if version != "" {
		if _, ok := parseVersion(version); !ok {
			return fmt.Errorf("kernel: service %q version %q is not a version (want x.y[.z])", name, version)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	existing := r.entries[name]
	if len(existing) > 0 && !multi {
		return fmt.Errorf("kernel: service %q already provided by %q", name, providerName(existing[0].Provider))
	}
	for _, e := range existing {
		if e.Provider == provider && provider != "" {
			return fmt.Errorf("kernel: plugin %q already provides service %q", provider, name)
		}
	}
	r.entries[name] = append(existing, api.ServiceEntry{
		Name: name, Version: version, Provider: provider, Service: svc,
	})
	return nil
}

func providerName(p string) string {
	if p == "" {
		return "<host>"
	}
	return p
}

func (r *registry) Lookup(name string) (any, bool) {
	entry, ok := r.lookupEntry(name)
	if !ok {
		return nil, false
	}
	return entry.Service, true
}

// lookupEntry returns the primary entry for name, resolving plugin
// names/aliases to their primary service when name itself is not a
// registered service.
func (r *registry) lookupEntry(name string) (api.ServiceEntry, bool) {
	r.mu.RLock()
	entries := r.entries[name]
	r.mu.RUnlock()
	if len(entries) > 0 {
		return entries[0], true
	}
	if r.resolveAlias != nil {
		if service, ok := r.resolveAlias(name); ok && service != name {
			r.mu.RLock()
			entries = r.entries[service]
			r.mu.RUnlock()
			if len(entries) > 0 {
				return entries[0], true
			}
		}
	}
	return api.ServiceEntry{}, false
}

func (r *registry) MustLookup(name string) any {
	svc, ok := r.Lookup(name)
	if !ok {
		panic(fmt.Sprintf("kernel: required service %q not registered — check plugin Dependencies() and manifest ordering", name))
	}
	return svc
}

// LookupAll returns every provider of name, primary first.
func (r *registry) LookupAll(name string) []api.ServiceEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := r.entries[name]
	if len(entries) == 0 && r.resolveAlias != nil {
		if service, ok := r.resolveAlias(name); ok {
			entries = r.entries[service]
		}
	}
	out := make([]api.ServiceEntry, len(entries))
	copy(out, entries)
	return out
}

// LookupVersion returns the highest-versioned provider satisfying
// constraint: "x", "x.y" or "x.y.z" (exact prefix match) or ">=x.y.z".
// Providers with no version count as 0.0.0.
func (r *registry) LookupVersion(name, constraint string) (any, bool) {
	entries := r.LookupAll(name)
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

func versionSatisfies(version, constraint string) bool {
	constraint = strings.TrimSpace(constraint)
	if constraint == "" {
		return true
	}
	if strings.HasPrefix(constraint, ">=") {
		return compareVersions(version, strings.TrimSpace(constraint[2:])) >= 0
	}
	v, ok := parseVersion(version)
	if !ok {
		v = [3]int{}
	}
	c, ok := parseVersion(constraint)
	if !ok {
		return false
	}
	parts := len(strings.Split(strings.TrimPrefix(constraint, "v"), "."))
	for i := 0; i < parts && i < 3; i++ {
		if v[i] != c[i] {
			return false
		}
	}
	return true
}

// removeProvider drops every entry provider registered under names.
func (r *registry) removeProvider(provider string, names []string) {
	if len(names) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range names {
		entries := r.entries[name]
		kept := entries[:0]
		for _, e := range entries {
			if e.Provider != provider {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(r.entries, name)
		} else {
			r.entries[name] = kept
		}
	}
}

// removeAll drops the named services entirely (host/legacy cleanup).
func (r *registry) removeAll(names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		delete(r.entries, n)
	}
}

var _ api.Registry = (*registry)(nil)
var _ api.MultiProviderRegistry = (*registry)(nil)
