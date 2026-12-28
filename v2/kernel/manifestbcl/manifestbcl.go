// Package manifestbcl loads kernel.Manifest from a BCL file and
// watches it for changes. It lives outside package kernel so the
// kernel (and embedders who build a Manifest in code) don't link the
// oarkflow/config + BCL parser stack — part of the lightweight build
// profile story (docs/BUILD_PROFILES.md).
//
// Loading is strict: a garbage/empty file, an unknown block type, a
// duplicate plugin block, an empty label, a non-bool `enabled`, a
// non-map `config`, or an unknown key inside a plugin block is a
// loud error. Previously all of these silently produced a different
// (often empty) manifest that booted zero plugins.
package manifestbcl

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	bcl "github.com/oarkflow/config/parsers/bcl"
	"github.com/oarkflow/config/providers/file"

	oarkconfig "github.com/oarkflow/config"

	"github.com/oarkflow/velocity/v2/kernel"
)

// Load reads and strictly decodes a BCL manifest file:
//
//	plugin "storage-lsm" {
//	  enabled true
//	  config {
//	    dir "./data/velocityd"
//	  }
//	}
//
// Both "plugin" and "plugins" block keywords are accepted (the
// latter is what bcl.Marshal emits for the Manifest struct tag).
func Load(path string) (kernel.Manifest, error) {
	mgr, err := oarkconfig.Load(context.Background(),
		oarkconfig.WithProviders(file.Required(path, bcl.New())))
	if err != nil {
		return kernel.Manifest{}, fmt.Errorf("manifestbcl: loading %q: %w", path, err)
	}

	var blocks []map[string]any
	switch v := mgr.Get("$blocks").(type) {
	case []map[string]any:
		blocks = v
	case []any:
		for _, item := range v {
			bm, ok := item.(map[string]any)
			if !ok {
				return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: malformed block entry %T", path, item)
			}
			blocks = append(blocks, bm)
		}
	case nil:
		// No blocks at all: garbage, empty, or label-less input.
	default:
		return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: unexpected $blocks type %T", path, v)
	}
	if len(blocks) == 0 {
		return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q contains no plugin blocks (garbage or empty manifest?)", path)
	}

	var m kernel.Manifest
	seen := make(map[string]bool, len(blocks))
	for _, b := range blocks {
		blockType, _ := b["type"].(string)
		if blockType != "plugin" && blockType != "plugins" {
			return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: unknown block type %q (want \"plugin\")", path, blockType)
		}
		name, _ := b["id"].(string)
		if name == "" {
			return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: plugin block with empty/missing label", path)
		}
		if seen[name] {
			return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: duplicate plugin block %q", path, name)
		}
		seen[name] = true
		body, ok := b["body"].(map[string]any)
		if !ok {
			return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: plugin %q block body is not a map", path, name)
		}
		var keys []string
		for key := range body {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if key != "enabled" && key != "config" {
				return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: plugin %q has unknown key %q (want \"enabled\" and/or \"config\")", path, name, key)
			}
		}
		enabledRaw, present := body["enabled"]
		if !present {
			return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: plugin %q is missing \"enabled\"", path, name)
		}
		enabled, ok := enabledRaw.(bool)
		if !ok {
			return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: plugin %q \"enabled\" must be a bool, got %T (%v)", path, name, enabledRaw, enabledRaw)
		}
		var cfg map[string]any
		if cfgRaw, present := body["config"]; present {
			cfgMap, ok := cfgRaw.(map[string]any)
			if !ok {
				return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: plugin %q \"config\" must be a block, got %T (%v)", path, name, cfgRaw, cfgRaw)
			}
			cfg = cfgMap
		}
		m.Plugins = append(m.Plugins, kernel.PluginSpec{Name: name, Enabled: enabled, Config: cfg})
	}
	if err := m.Validate(); err != nil {
		return kernel.Manifest{}, fmt.Errorf("manifestbcl: %q: %w", path, err)
	}
	return m, nil
}

// Watch polls path every interval and calls onChange with the freshly
// parsed Manifest when the file's content changes. Parse and
// onChange errors are reported via onError (when non-nil) and the
// change is NOT consumed: it is retried on the next poll, so a
// transient bad edit or failed reload is applied once fixed, without
// needing another edit. Runs until ctx is cancelled.
func Watch(ctx context.Context, path string, interval time.Duration, onChange func(kernel.Manifest) error, onError func(error)) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if onChange == nil {
		return
	}
	w := &watcher{path: path, last: fileStamp(path), onChange: onChange, onError: onError}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.check()
		}
	}
}

type stamp struct {
	modTime time.Time
	size    int64
	hash    uint64
	exists  bool
}

func fileStamp(path string) stamp {
	data, err := os.ReadFile(path)
	if err != nil {
		return stamp{}
	}
	fi, _ := os.Stat(path)
	s := stamp{size: int64(len(data)), exists: true, hash: fnv(data)}
	if fi != nil {
		s.modTime = fi.ModTime()
	}
	return s
}

// fnv is FNV-1a; content hashing catches same-mtime/restored edits
// that mtime-only polling missed.
func fnv(data []byte) uint64 {
	h := uint64(1469598103934665603)
	for _, b := range data {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return h
}

// watcher tracks the last applied stamp and the last stamp that
// failed to parse (reported once per distinct bad content; a fix
// changes the stamp and is applied). An onChange failure is retried
// on the next poll with the same content.
type watcher struct {
	path     string
	last     stamp
	failed   stamp
	onChange func(kernel.Manifest) error
	onError  func(error)
}

func (w *watcher) check() {
	current := fileStamp(w.path)
	if !current.exists || current == w.last || current == w.failed {
		return
	}
	m, err := Load(w.path)
	if err != nil {
		w.failed = current
		if w.onError != nil {
			w.onError(err)
		}
		return
	}
	if err := w.onChange(m); err != nil {
		if w.onError != nil {
			w.onError(err)
		}
		return // not consumed: retry next poll
	}
	w.last = current
	w.failed = stamp{}
}
