package wasmactivity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestWasmRefusedHonestlyAndSandboxExecRuns(t *testing.T) {
	ctx := context.Background()
	svc := NewService()
	// Minimal valid WASM module: magic + version.
	mod := filepath.Join(t.TempDir(), "activity.wasm")
	if err := os.WriteFile(mod, []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunActivity(ctx, api.WasmActivitySpec{Name: "m", ModulePath: mod}, nil); !errors.Is(err, api.ErrWasmRuntimeUnavailable) {
		t.Fatalf("valid wasm not refused loudly: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.wasm")
	_ = os.WriteFile(bad, []byte("not wasm"), 0o644)
	if _, err := svc.RunActivity(ctx, api.WasmActivitySpec{Name: "b", ModulePath: bad}, nil); err == nil ||
		errors.Is(err, api.ErrWasmRuntimeUnavailable) {
		t.Fatalf("bad magic: %v", err)
	}
	// Sandbox-exec fallback: /bin/cat echoes the JSON input object.
	cat, err := filepath.EvalSymlinks("/bin/cat")
	if err != nil {
		t.Skip("no /bin/cat")
	}
	res, err := svc.RunActivity(ctx, api.WasmActivitySpec{Name: "echo",
		FallbackCommand: cat, Timeout: 5 * time.Second}, map[string]any{"hello": "world"})
	if err != nil || res.Mode != "sandbox-exec" || res.Output["hello"] != "world" {
		t.Fatalf("sandbox-exec: %+v %v", res, err)
	}
	// Allowlist enforcement.
	restricted := NewService(WithAllowedCommands([]string{"/bin/true"}))
	if _, err := restricted.RunActivity(ctx, api.WasmActivitySpec{Name: "x",
		FallbackCommand: cat}, nil); !errors.Is(err, api.ErrSubprocessCapability) {
		t.Fatalf("allowlist: %v", err)
	}
}
