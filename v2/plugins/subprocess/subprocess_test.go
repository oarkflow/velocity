package subprocess

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/plugins/operation"
)

// BuildExamplePlugin compiles examples/subprocess_plugin to a temp binary.
func BuildExamplePlugin(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "example-echo")
	cmd := exec.Command("go", "build", "-o", out,
		"github.com/oarkflow/velocity/v2/examples/subprocess_plugin")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=go1.27.0")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build example plugin: %v\n%s", err, raw)
	}
	return out
}

func TestSubprocessHandshakeCallTimeoutCapability(t *testing.T) {
	ctx := context.Background()
	bin := BuildExamplePlugin(t)
	reg := operation.NewRegistry()
	svc := NewService(WithRegistry(reg))
	info, err := svc.Start(ctx, api.SubprocessSpec{Name: "echo", Command: bin,
		Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if info.Protocol != 1 || len(info.Operations) != 4 {
		t.Fatalf("info: %+v", info)
	}
	out, err := svc.Call(ctx, "echo", "add", map[string]any{"a": 2.0, "b": 3.0})
	if err != nil || out["sum"] != 5.0 {
		t.Fatalf("add: %v %v", out, err)
	}
	// Registered into operation registry as echo.add.
	res, err := reg.Dispatch(ctx, api.OperationCall{Name: "echo.echo", Input: map[string]any{"msg": "hi"}})
	if err != nil || res.Output["msg"] != "hi" {
		t.Fatalf("registry dispatch: %+v %v", res, err)
	}
	if _, err := svc.Call(ctx, "echo", "fail", nil); err == nil {
		t.Fatal("plugin error swallowed")
	}
	// Relative command refused (no PATH/basename lookup).
	if _, err := svc.Start(ctx, api.SubprocessSpec{Name: "rel", Command: "echo"}); !errors.Is(err, api.ErrSubprocessProtocol) {
		t.Fatalf("relative command: %v", err)
	}
	if err := svc.Stop("echo"); err != nil {
		t.Fatal(err)
	}
	if len(svc.List()) != 0 {
		t.Fatal("plugin still listed after stop")
	}

	// Timeout kills the process.
	svc2 := NewService()
	if _, err := svc2.Start(ctx, api.SubprocessSpec{Name: "slow", Command: bin,
		Timeout: 100 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.Call(ctx, "slow", "sleep", map[string]any{"ms": 5000.0}); err == nil {
		t.Fatal("sleep call did not time out")
	}
	if svc2.List()[0].Running {
		t.Fatal("timed-out process still marked running")
	}
	_ = svc2.Stop("slow")
}
