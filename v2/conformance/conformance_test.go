package conformance_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/conformance"
	"github.com/oarkflow/velocity/v2/plugins/operation"
	"github.com/oarkflow/velocity/v2/plugins/pubsub"
	"github.com/oarkflow/velocity/v2/plugins/queue"
	"github.com/oarkflow/velocity/v2/plugins/scheduler"
	"github.com/oarkflow/velocity/v2/plugins/subprocess"
	"github.com/oarkflow/velocity/v2/plugins/wasmactivity"
	"github.com/oarkflow/velocity/v2/plugins/webhook"
	"github.com/oarkflow/velocity/v2/plugins/workflow"
)

func TestOperationsPluginsConformance(t *testing.T) {
	kv := operation.NewMemKV()
	reg := operation.NewRegistry()
	conformance.RunPluginTests(t, func() api.Plugin { return operation.New() },
		conformance.WithService("kv", api.KVService(kv)))
	conformance.RunPluginTests(t, func() api.Plugin { return queue.New() },
		conformance.WithService("kv", api.KVService(kv)))
	conformance.RunPluginTests(t, func() api.Plugin { return scheduler.New() },
		conformance.WithService("kv", api.KVService(kv)),
		conformance.WithService("operation", api.OperationRegistry(reg)))
	conformance.RunPluginTests(t, func() api.Plugin { return pubsub.New() },
		conformance.WithService("kv", api.KVService(kv)))
	conformance.RunPluginTests(t, func() api.Plugin { return webhook.New() },
		conformance.WithService("kv", api.KVService(kv)),
		conformance.WithService("operation", api.OperationRegistry(reg)))
	conformance.RunPluginTests(t, func() api.Plugin { return workflow.New() },
		conformance.WithService("kv", api.KVService(kv)),
		conformance.WithService("operation", api.OperationRegistry(reg)))
	conformance.RunPluginTests(t, func() api.Plugin { return subprocess.New() },
		conformance.WithService("operation", api.OperationRegistry(reg)))
	conformance.RunPluginTests(t, func() api.Plugin { return wasmactivity.New() })
}

// The external example plugin passes the subprocess runtime contract:
// handshake, operations, clean shutdown.
func TestSubprocessExamplePassesRuntimeContract(t *testing.T) {
	out := filepath.Join(t.TempDir(), "example-echo")
	cmd := exec.Command("go", "build", "-o", out,
		"github.com/oarkflow/velocity/v2/examples/subprocess_plugin")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=go1.27.0")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build example: %v\n%s", err, raw)
	}
	svc := subprocess.NewService()
	ctx := context.Background()
	info, err := svc.Start(ctx, api.SubprocessSpec{Name: "example", Command: out,
		Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if info.Version == "" || len(info.Operations) == 0 {
		t.Fatalf("handshake info incomplete: %+v", info)
	}
	res, err := svc.Call(ctx, "example", "echo", map[string]any{"msg": "conformance"})
	if err != nil || res["msg"] != "conformance" {
		t.Fatalf("echo: %v %v", res, err)
	}
	if err := svc.Stop("example"); err != nil {
		t.Fatal(err)
	}
}
