package kernel

import (
	"fmt"
	"sort"
	"strings"

	"github.com/oarkflow/velocity/v2/api"
)

// pluginInfo is the kernel's resolved view of one plugin candidate or
// running plugin: canonical name, descriptor, and dependency entries
// as declared (plugin names, aliases, or service names).
type pluginInfo struct {
	name     string
	desc     api.Descriptor
	deps     []string // hard dependency entries
	optDeps  []string // optional dependency entries
	instance api.Plugin
	// declared is true when desc came from the registry or the
	// plugin's own Descriptor() — only then are service lookups
	// capability-enforced. A legacy plugin booted by explicit
	// instance with no descriptor anywhere keeps legacy lookup
	// behaviour (config scoping, source authentication, and facade
	// invalidation still apply).
	declared bool
}

// universe is the set of plugins the kernel knows about for name /
// alias / service resolution, whether enabled or not.
type universe struct {
	byName   map[string]*pluginInfo // canonical
	alias    map[string]string      // alias -> canonical
	provider map[string][]string    // service name -> provider plugin names
}

func newUniverse(infos []*pluginInfo) (*universe, error) {
	u := &universe{
		byName:   make(map[string]*pluginInfo),
		alias:    make(map[string]string),
		provider: make(map[string][]string),
	}
	for _, info := range infos {
		if info.name == "" {
			return nil, fmt.Errorf("kernel: plugin with empty Name()")
		}
		if _, dup := u.byName[info.name]; dup {
			return nil, fmt.Errorf("kernel: duplicate plugin %q supplied to Boot/Reload", info.name)
		}
		u.byName[info.name] = info
	}
	for _, info := range infos {
		for _, alias := range info.desc.Aliases {
			if alias == info.name {
				continue
			}
			if _, clash := u.byName[alias]; clash {
				return nil, fmt.Errorf("kernel: alias %q of plugin %q collides with a plugin of that name", alias, info.name)
			}
			if owner, clash := u.alias[alias]; clash && owner != info.name {
				return nil, fmt.Errorf("kernel: alias %q claimed by both %q and %q", alias, owner, info.name)
			}
			u.alias[alias] = info.name
		}
		for _, svc := range info.desc.Provides {
			u.provider[svc.Name] = append(u.provider[svc.Name], info.name)
		}
	}
	return u, nil
}

func (u *universe) canonical(name string) (string, bool) {
	if _, ok := u.byName[name]; ok {
		return name, true
	}
	canonical, ok := u.alias[name]
	return canonical, ok
}

// resolveEntry maps one dependency entry to the plugin(s) it refers
// to: a plugin name/alias resolves to that plugin; a service name
// resolves to every known provider of the service (this is what makes
// kv's optional dependency on the "crypto" *service* order correctly
// after whichever crypto plugin is enabled). Unresolvable entries
// return nil.
func (u *universe) resolveEntry(entry string) []string {
	if canonical, ok := u.canonical(entry); ok {
		return []string{canonical}
	}
	if providers, ok := u.provider[entry]; ok {
		return append([]string{}, providers...)
	}
	return nil
}

// edges returns resolved hard/optional dependency plugin names for
// info, restricted to enabled. Hard entries that resolve to nothing,
// or only to disabled plugins, are errors. Optional entries that
// resolve to nothing enabled are simply absent.
func (u *universe) edges(info *pluginInfo, enabled map[string]bool) (hard, optional []string, err error) {
	seen := make(map[string]bool)
	for _, entry := range info.deps {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		targets := u.resolveEntry(entry)
		if len(targets) == 0 {
			return nil, nil, fmt.Errorf("kernel: plugin %q depends on %q, which is not a registered plugin or provided service", info.name, entry)
		}
		anyEnabled := false
		for _, t := range targets {
			if t == info.name {
				return nil, nil, fmt.Errorf("kernel: plugin %q depends on itself (%q)", info.name, entry)
			}
			if enabled[t] {
				anyEnabled = true
				if !seen[t] {
					seen[t] = true
					hard = append(hard, t)
				}
			}
		}
		if !anyEnabled {
			return nil, nil, fmt.Errorf("kernel: plugin %q depends on %q (%s), which is not enabled in the manifest", info.name, entry, strings.Join(targets, ", "))
		}
	}
	for _, entry := range info.optDeps {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		for _, t := range u.resolveEntry(entry) {
			if t != info.name && enabled[t] && !seen[t] {
				seen[t] = true
				optional = append(optional, t)
			}
		}
	}
	// Declared optional services are optional dependencies too, so a
	// late-appearing provider rebinds (re-Inits) its consumers.
	for _, svc := range info.desc.OptionalServices {
		for _, t := range u.provider[svc] {
			if t != info.name && enabled[t] && !seen[t] {
				seen[t] = true
				optional = append(optional, t)
			}
		}
	}
	sort.Strings(hard)
	sort.Strings(optional)
	return hard, optional, nil
}

// resolveOrder topologically sorts the enabled plugins. Independent
// plugins are ordered by name, so boot order is deterministic across
// runs (previously map-iteration random). Optional dependencies order
// before their consumers when enabled and are skipped when not.
func resolveOrder(u *universe, enabled map[string]bool) ([]string, error) {
	indegree := make(map[string]int, len(enabled))
	dependents := make(map[string][]string)
	for name := range enabled {
		info, ok := u.byName[name]
		if !ok {
			return nil, fmt.Errorf("kernel: plugin %q is enabled in the manifest but not registered", name)
		}
		hard, optional, err := u.edges(info, enabled)
		if err != nil {
			return nil, err
		}
		deps := append(append([]string{}, hard...), optional...)
		indegree[name] = len(deps)
		for _, dep := range deps {
			dependents[dep] = append(dependents[dep], name)
		}
	}
	var ready []string
	for name, deg := range indegree {
		if deg == 0 {
			ready = append(ready, name)
		}
	}
	sort.Strings(ready)
	var ordered []string
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		ordered = append(ordered, name)
		next := dependents[name]
		sort.Strings(next)
		for _, dependent := range next {
			indegree[dependent]--
			if indegree[dependent] == 0 {
				ready = append(ready, dependent)
			}
		}
		sort.Strings(ready)
	}
	if len(ordered) != len(enabled) {
		var stuck []string
		for name, deg := range indegree {
			if deg > 0 {
				stuck = append(stuck, name)
			}
		}
		sort.Strings(stuck)
		return nil, fmt.Errorf("kernel: dependency cycle detected among plugins: %s", strings.Join(stuck, ", "))
	}
	return ordered, nil
}

// reverseDependents returns seeds plus every enabled plugin that
// transitively depends on a seed. With includeOptional, optional
// edges count (consumers must rebind when an optional provider
// appears/disappears/changes); without it, only hard edges count
// (used for the "still enabled but depends on removed plugin"
// refusal, which must NOT fire for optional dependencies).
func reverseDependents(u *universe, enabled map[string]bool, seeds []string, includeOptional bool) map[string]bool {
	dependsOn := make(map[string][]string, len(enabled))
	for name := range enabled {
		info, ok := u.byName[name]
		if !ok {
			continue
		}
		hard, optional, err := u.edges(info, enabled)
		if err != nil {
			// Graph was validated before this is called on the new
			// manifest; on the old graph a removed provider makes
			// hard edges unresolvable, which is exactly the case we
			// are computing affected sets for — fall back to raw
			// resolution without the enabled check.
			hard = u.resolveEntries(info.deps, enabled)
			optional = u.resolveEntries(info.optDeps, enabled)
			for _, svc := range info.desc.OptionalServices {
				optional = append(optional, u.provider[svc]...)
			}
		}
		deps := hard
		if includeOptional {
			deps = append(append([]string{}, hard...), optional...)
		}
		dependsOn[name] = deps
	}
	affected := make(map[string]bool, len(seeds))
	for _, s := range seeds {
		affected[s] = true
	}
	for changed := true; changed; {
		changed = false
		for name, deps := range dependsOn {
			if affected[name] {
				continue
			}
			for _, d := range deps {
				if affected[d] {
					affected[name] = true
					changed = true
					break
				}
			}
		}
	}
	return affected
}

func (u *universe) resolveEntries(entries []string, enabled map[string]bool) []string {
	var out []string
	seen := make(map[string]bool)
	for _, entry := range entries {
		for _, t := range u.resolveEntry(entry) {
			if enabled[t] && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}
