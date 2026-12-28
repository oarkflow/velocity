package kernel

import (
	"context"
	"fmt"
	"reflect"
	"sort"

	"github.com/oarkflow/velocity/v2/api"
)

// Reload applies newManifest to a running kernel atomically:
//
//  1. The new manifest is fully validated (names, schemas, dependency
//     graph) before anything running is touched; an invalid manifest
//     is refused with the old configuration untouched.
//  2. The affected set is computed: added + removed + config-changed
//     - dependency-changed plugins, plus every transitive dependent
//     (hard AND optional — an optional consumer rebinds when its
//     provider appears, disappears, or is replaced, but removing an
//     optional provider is never refused).
//  3. Affected running plugins are Stopped (reverse order), the new
//     config is swapped in, and affected/new plugins are Init+Started
//     in dependency order. Untouched plugins keep their running
//     instances — candidate instances supplied for them are discarded,
//     never swapped in uninitialised (the old reload corruption).
//  4. If stopping or starting fails, the kernel rolls back: new
//     plugins are torn down, the old manifest/config is restored, and
//     the previously running affected plugins are re-Init+Started
//     (fresh instances from their factories when available, otherwise
//     the same instances). Only if rollback itself fails does the
//     kernel enter the failed state, with whatever is still running
//     tracked for Shutdown.
//
// `all` is the candidate plugin list (e.g. bootstrap.AllPlugins).
// Prefer ReloadRegistered, where the kernel constructs candidates
// from descriptor factories itself.
func (k *Kernel) Reload(ctx context.Context, newManifest Manifest, all []api.Plugin) error {
	infos, err := k.infosForInstances(all)
	if err != nil {
		return err
	}
	return k.reload(ctx, newManifest, infos)
}

// ReloadRegistered is Reload with factory-constructed candidates from
// the descriptor registry.
func (k *Kernel) ReloadRegistered(ctx context.Context, newManifest Manifest) error {
	// Canonical enabled set for factory construction.
	alias := make(map[string]string)
	for _, d := range k.Descriptors() {
		for _, a := range d.Aliases {
			alias[a] = d.Name
		}
	}
	enabled := make(map[string]bool)
	for name := range newManifest.Enabled() {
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
	return k.reload(ctx, newManifest, infos)
}

func (k *Kernel) reload(ctx context.Context, newManifest Manifest, candidates []*pluginInfo) error {
	k.lifecycleMu.Lock()
	defer k.lifecycleMu.Unlock()

	k.mu.RLock()
	state := k.state
	oldManifest := k.manifest
	oldRecords := k.records
	oldOrder := append([]string{}, k.order...)
	k.mu.RUnlock()
	if state != stateRunning {
		return fmt.Errorf("kernel: Reload called in state %q (kernel must be running)", state)
	}

	// Universe: candidates + running plugins (a removed plugin may
	// not be in the candidate list, but its dependents' edges still
	// need resolving) + registered descriptors.
	universeInfos := append([]*pluginInfo{}, candidates...)
	candidateByName := make(map[string]*pluginInfo, len(candidates))
	for _, info := range candidates {
		candidateByName[info.name] = info
	}
	for name, rec := range oldRecords {
		if candidateByName[name] == nil {
			universeInfos = append(universeInfos, rec.info)
		}
	}
	u, err := k.buildUniverse(universeInfos)
	if err != nil {
		return fmt.Errorf("kernel: reload refused, new manifest is invalid (old configuration still running): %w", err)
	}
	newEnabled, err := k.canonicalEnabled(u, newManifest, newManifest.Enabled())
	if err != nil {
		return fmt.Errorf("kernel: reload refused, new manifest is invalid (old configuration still running): %w", err)
	}
	if err := k.validateConfigs(u, newManifest, newEnabled); err != nil {
		return fmt.Errorf("kernel: reload refused, new manifest is invalid (old configuration still running): %w", err)
	}
	newOrder, err := resolveOrder(u, newEnabled)
	if err != nil {
		return fmt.Errorf("kernel: reload refused, new manifest is invalid (old configuration still running): %w", err)
	}
	// Every enabled plugin needs a candidate instance to start or
	// cycle with. (Untouched plugins discard theirs.)
	for name := range newEnabled {
		info := candidateByName[name]
		if info == nil || info.instance == nil {
			if oldRecords[name] == nil {
				return fmt.Errorf("kernel: reload refused, plugin %q is enabled but no instance/factory was supplied (old configuration still running)", name)
			}
		}
	}

	oldEnabled := make(map[string]bool, len(oldRecords))
	for name := range oldRecords {
		oldEnabled[name] = true
	}

	var added, removed, changed []string
	for name := range newEnabled {
		old, wasRunning := oldRecords[name]
		if !wasRunning {
			added = append(added, name)
			continue
		}
		if configChanged(oldManifest, newManifest, old.info) {
			changed = append(changed, name)
			continue
		}
		// Dependency-set change (e.g. storage backend swap changes
		// kv's constructor dependency) cycles the consumer even
		// though its own config is unchanged.
		if candidate := candidateByName[name]; candidate != nil {
			if !sameStringSet(old.info.deps, candidate.deps) ||
				!sameStringSet(old.info.optDeps, candidate.optDeps) ||
				old.info.desc.Version != candidate.desc.Version {
				changed = append(changed, name)
			}
		}
	}
	for name := range oldEnabled {
		if !newEnabled[name] {
			removed = append(removed, name)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)

	if len(added) == 0 && len(removed) == 0 && len(changed) == 0 {
		k.mu.Lock()
		k.manifest = newManifest
		k.cfg = newConfigStore(newManifest)
		k.universe = u
		k.mu.Unlock()
		k.log.Info("kernel: reload — no changes detected")
		return nil
	}

	// Refusal: a removed plugin with a still-enabled HARD dependent.
	// (resolveOrder already errors when the dependent's hard entry
	// resolves only to the removed plugin; this gives the clearer
	// lifecycle message and covers service-name entries with another
	// provider.) Optional dependents never refuse: they rebind.
	if len(removed) > 0 {
		hardAffected := reverseDependents(u, oldEnabled, removed, false)
		for _, r := range removed {
			for name := range hardAffected {
				if name != r && newEnabled[name] && hardDependsOn(u, name, r, oldEnabled) {
					// Only refuse if the new graph still needs r:
					// if the dependent's entry now resolves to a
					// replacement provider, resolveOrder passed and
					// cycling handles it.
					if !newGraphSatisfies(u, name, newEnabled) {
						return fmt.Errorf("kernel: reload refused, plugin %q is still enabled but depends on %q, which the new manifest disables (old configuration still running)", name, r)
					}
				}
			}
		}
	}

	// Affected set over both graphs: old graph catches dependents of
	// removed/changed plugins; new graph catches optional consumers
	// of added plugins and dependents under new wiring.
	seeds := append(append(append([]string{}, added...), removed...), changed...)
	affected := reverseDependents(u, oldEnabled, seeds, true)
	for name := range reverseDependents(u, newEnabled, seeds, true) {
		affected[name] = true
	}

	var stopRecords []*pluginRecord // old order; stopSet reverses
	for _, name := range oldOrder {
		if affected[name] && oldRecords[name] != nil {
			stopRecords = append(stopRecords, oldRecords[name])
		}
	}
	var startNames []string
	for _, name := range newOrder {
		if affected[name] {
			startNames = append(startNames, name)
		}
	}

	k.setState(stateReloading)

	// Phase 1: stop affected. On failure, roll back by restarting
	// what was stopped under the old manifest.
	if err := k.stopSet(ctx, stopRecords); err != nil {
		rollbackErr := k.rollbackReload(ctx, u, oldManifest, oldEnabled, stopRecords, nil)
		if rollbackErr != nil {
			k.enterFailed(stopRecords, nil)
			return fmt.Errorf("kernel: reload stop failed (%v) and rollback failed: %w", err, rollbackErr)
		}
		k.setState(stateRunning)
		return fmt.Errorf("kernel: reload aborted while stopping, old configuration restored: %w", err)
	}

	// Phase 2: swap config/manifest, start affected+added with
	// candidate (factory-fresh) instances. Untouched records keep
	// their running instances.
	k.mu.Lock()
	k.manifest = newManifest
	k.cfg = newConfigStore(newManifest)
	k.universe = u
	k.mu.Unlock()

	var startRecords []*pluginRecord
	for _, name := range startNames {
		info := candidateByName[name]
		if info == nil {
			// Enabled, affected, was running, but no candidate:
			// re-Init the running instance.
			info = oldRecords[name].info
		}
		startRecords = append(startRecords, k.newRecord(info, u, newEnabled))
	}
	if err := k.startSet(ctx, startRecords); err != nil {
		// startSet already tore down the new set. Restore old
		// manifest/config and restart the old affected set.
		rollbackErr := k.rollbackReload(ctx, u, oldManifest, oldEnabled, stopRecords, startRecords)
		if rollbackErr != nil {
			k.enterFailed(stopRecords, startRecords)
			return fmt.Errorf("kernel: reload failed (%v) and rollback failed: %w", err, rollbackErr)
		}
		k.setState(stateRunning)
		return fmt.Errorf("kernel: reload failed, old configuration restored: %w", err)
	}

	// Commit: untouched old records + new records, in new order.
	k.mu.Lock()
	records := make(map[string]*pluginRecord, len(newOrder))
	for _, name := range newOrder {
		if affected[name] {
			continue
		}
		records[name] = oldRecords[name]
	}
	for _, rec := range startRecords {
		records[rec.info.name] = rec
	}
	k.records = records
	k.order = newOrder
	k.state = stateRunning
	k.mu.Unlock()
	k.log.Info("kernel: reload applied", "added", len(added), "removed", len(removed), "changed", len(changed), "cycled", len(startNames))
	return nil
}

// rollbackReload restores the old manifest/config and restarts the
// previously running affected plugins (fresh factory instances when
// the descriptor has a factory, else the same instances re-Init'd).
// newRecords, when non-nil, were already torn down by startSet.
func (k *Kernel) rollbackReload(ctx context.Context, u *universe, oldManifest Manifest, oldEnabled map[string]bool, oldAffected []*pluginRecord, _ []*pluginRecord) error {
	k.mu.Lock()
	k.manifest = oldManifest
	k.cfg = newConfigStore(oldManifest)
	k.mu.Unlock()

	var records []*pluginRecord
	for _, old := range oldAffected {
		info := old.info
		if info.desc.Factory != nil {
			if instance, err := callFactory(info.desc, oldEnabled); err == nil {
				if fresh, err := k.infoForInstance(instance); err == nil {
					info = fresh
				}
			}
		}
		records = append(records, k.newRecord(info, u, oldEnabled))
	}
	if err := k.startSet(ctx, records); err != nil {
		return err
	}
	// Swap the restarted records into the running set.
	k.mu.Lock()
	for _, rec := range records {
		k.records[rec.info.name] = rec
	}
	k.mu.Unlock()
	return nil
}

// enterFailed records whatever is still running after a failed
// rollback so Shutdown can clean it up, and marks the kernel failed.
func (k *Kernel) enterFailed(oldAffected, newRecords []*pluginRecord) {
	k.mu.Lock()
	defer k.mu.Unlock()
	// Records that were stopped and not restarted are dropped;
	// untouched records remain. Order is filtered to survivors.
	stopped := make(map[string]bool)
	for _, rec := range oldAffected {
		stopped[rec.info.name] = true
	}
	for name := range stopped {
		delete(k.records, name)
	}
	var order []string
	for _, name := range k.order {
		if k.records[name] != nil {
			order = append(order, name)
		}
	}
	k.order = order
	k.state = stateFailed
	k.log.Error("kernel entered failed state after reload rollback failure", "still_running", len(order))
}

func configChanged(oldManifest, newManifest Manifest, info *pluginInfo) bool {
	names := append([]string{info.name}, info.desc.Aliases...)
	oldSpec, _ := oldManifest.specFor(names...)
	newSpec, _ := newManifest.specFor(names...)
	return !reflect.DeepEqual(oldSpec.Config, newSpec.Config)
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]int, len(a))
	for _, s := range a {
		set[s]++
	}
	for _, s := range b {
		set[s]--
		if set[s] < 0 {
			return false
		}
	}
	return true
}

// hardDependsOn reports whether plugin `name` hard-depends (directly,
// resolved) on `target` in the given enabled graph.
func hardDependsOn(u *universe, name, target string, enabled map[string]bool) bool {
	info := u.byName[name]
	if info == nil {
		return false
	}
	for _, entry := range info.deps {
		for _, t := range u.resolveEntry(entry) {
			if t == target {
				return true
			}
		}
	}
	return false
}

// newGraphSatisfies reports whether name's hard dependencies all
// resolve to enabled plugins in the new graph.
func newGraphSatisfies(u *universe, name string, enabled map[string]bool) bool {
	info := u.byName[name]
	if info == nil {
		return false
	}
	_, _, err := u.edges(info, enabled)
	return err == nil
}
