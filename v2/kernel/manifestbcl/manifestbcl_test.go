package manifestbcl_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/bcl"

	"github.com/oarkflow/velocity/v2/kernel"
	"github.com/oarkflow/velocity/v2/kernel/manifestbcl"
)

func writeManifest(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.bcl")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Garbage manifests must be loud errors, never a silent 0-plugin boot.
func TestLoad_GarbageIsLoudError(t *testing.T) {
	cases := map[string]string{
		"garbage":       "hello world !!!\n",
		"key value":     "foo bar\n",
		"empty":         "",
		"unknown block": "widget \"x\" { enabled true }\n",
		"bad enabled":   "plugin \"kv\" { enabled \"yes\" }\n",
		"duplicate":     "plugin \"kv\" { enabled true }\nplugin \"kv\" { enabled false }\n",
		"unknown key":   "plugin \"kv\" { enabled true bogus 1 }\n",
		"no label":      "plugin { enabled true }\n",
		"bad config":    "plugin \"kv\" { enabled true config \"nope\" }\n",
		"no enabled":    "plugin \"kv\" { config { encrypt true } }\n",
		"malformed":     "plugin \"kv\" { enabled true config { ",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := manifestbcl.Load(writeManifest(t, content)); err == nil {
				t.Fatalf("manifest %q must be an error", content)
			}
		})
	}
}

func TestLoad_GoodManifest(t *testing.T) {
	path := writeManifest(t, "plugin \"kv\" { enabled true config { encrypt true } }\nplugin \"web\" { enabled false }\n")
	m, err := manifestbcl.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Plugins) != 2 || !m.Enabled()["kv"] || m.Enabled()["web"] {
		t.Fatalf("unexpected manifest: %+v", m)
	}
}

// Watch: a bad edit is reported and not consumed; fixing it applies.
func TestWatch_BadEditRetriedAfterFix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.bcl")
	write := func(content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("plugin \"a\" { enabled true }\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	applied := make(chan kernel.Manifest, 4)
	errs := make(chan error, 4)
	go manifestbcl.Watch(ctx, path, 20*time.Millisecond,
		func(m kernel.Manifest) error { applied <- m; return nil },
		func(err error) { errs <- err })
	time.Sleep(50 * time.Millisecond)

	write("garbage !!!\n")
	select {
	case <-errs:
	case <-time.After(2 * time.Second):
		t.Fatal("bad edit was not reported")
	}
	select {
	case m := <-applied:
		t.Fatalf("bad edit must not be applied: %+v", m)
	case <-time.After(100 * time.Millisecond):
	}

	write("plugin \"a\" { enabled true }\nplugin \"b\" { enabled true }\n")
	select {
	case m := <-applied:
		if len(m.Plugins) != 2 {
			t.Fatalf("fixed manifest not applied: %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fixed manifest was not applied (change was consumed by the bad edit)")
	}
}

// bcl.Marshal-generated manifests (plural/singular block keyword)
// still load.
func TestLoad_MarshalRoundTrip(t *testing.T) {
	m := kernel.Manifest{Plugins: []kernel.PluginSpec{
		{Name: "a", Enabled: true},
		{Name: "b", Enabled: true, Config: map[string]any{"x": "1"}},
	}}
	data, err := bcl.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := manifestbcl.Load(writeManifest(t, string(data)))
	if err != nil {
		t.Fatalf("marshal round-trip: %v\n%s", err, data)
	}
	if len(loaded.Plugins) != 2 {
		t.Fatalf("loaded %+v", loaded)
	}
}
