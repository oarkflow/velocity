package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/plugins/operation"
)

const orderBCL = `
workflow "order" {
  version 1
  step "reserve" {
    operation "inventory.reserve"
    compensate "inventory.release"
    depends_on []
  }
  step "charge" {
    operation "pay.charge"
    compensate "pay.refund"
    retries 1
    backoff_ms 1
    depends_on ["reserve"]
  }
  step "ship" {
    operation "ship.book"
    depends_on ["charge"]
  }
}
`

func testRegistry(t *testing.T, failShip bool, log *[]string) *operation.Registry {
	t.Helper()
	reg := operation.NewRegistry()
	mk := func(name string, fail bool) api.OperationDef {
		return api.OperationDef{Name: name, Handler: func(_ context.Context, c api.OperationCall) (map[string]any, error) {
			*log = append(*log, name)
			if fail {
				return nil, errors.New(name + " failed")
			}
			return map[string]any{"done": name}, nil
		}}
	}
	for _, d := range []api.OperationDef{
		mk("inventory.reserve", false), mk("inventory.release", false),
		mk("pay.charge", false), mk("pay.refund", false), mk("ship.book", failShip),
	} {
		if err := reg.Register(d); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

func TestWorkflowSagaCompensationReverseOrder(t *testing.T) {
	ctx := context.Background()
	var log []string
	svc := NewService(WithRegistry(testRegistry(t, true, &log)), WithKV(operation.NewMemKV()))
	if _, err := svc.DefineBCL([]byte(orderBCL)); err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Start(ctx, "order", 1, map[string]any{"sku": "x"}, "order-1")
	if err != nil {
		t.Fatal(err)
	}
	if inst.Status != api.WorkflowCompensated {
		t.Fatalf("status=%s err=%s", inst.Status, inst.Error)
	}
	want := "inventory.reserve,pay.charge,ship.book,pay.refund,inventory.release"
	if strings.Join(log, ",") != want {
		t.Fatalf("execution/compensation order:\n got %s\nwant %s", strings.Join(log, ","), want)
	}
	if inst.Steps["reserve"].Status != "compensated" || inst.Steps["ship"].Status != "failed" {
		t.Fatalf("step states: %+v", inst.Steps)
	}
	// Idempotent start returns same instance, does not re-run.
	again, _ := svc.Start(ctx, "order", 1, nil, "order-1")
	if again.ID != inst.ID {
		t.Fatal("idempotent start created new instance")
	}
}

func TestWorkflowApprovalSignalTimerAndBCLValidation(t *testing.T) {
	ctx := context.Background()
	var log []string
	svc := NewService(WithRegistry(testRegistry(t, false, &log)))
	_, err := svc.DefineBCL([]byte(`
workflow "gate" {
  version 2
  step "reserve" { operation "inventory.reserve" depends_on [] }
  step "wait" { kind "timer" wait_ms 1 depends_on ["reserve"] }
  step "ok" { kind "approval" depends_on ["wait"] }
  step "paid" { kind "signal" signal "payment" depends_on ["ok"] }
  step "ship" { operation "ship.book" depends_on ["paid"] }
}`))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Start(ctx, "gate", 0, nil, "")
	if err != nil || inst.Status != api.WorkflowWaitingApproval {
		t.Fatalf("approval park: %+v %v", inst, err)
	}
	inst, err = svc.Approve(ctx, inst.ID, "ok", true)
	if err != nil || inst.Status != api.WorkflowWaitingSignal {
		t.Fatalf("signal park: %+v %v", inst, err)
	}
	inst, err = svc.Signal(ctx, inst.ID, "payment", map[string]any{"amount": 10})
	if err != nil || inst.Status != api.WorkflowCompleted {
		t.Fatalf("complete: %+v %v", inst, err)
	}
	// BCL validation is loud.
	for _, bad := range []string{
		`workflow "x" { step "a" { operation "o" bogus_key 1 } }`,
		`workflow "x" { step "a" { depends_on ["ghost"] operation "o" } }`,
		`workflow "x" { step "a" { operation "o" depends_on ["b"] } step "b" { operation "o" depends_on ["a"] } }`,
		`workflow "x" { step "a" { kind "teleport" } }`,
		`nonsense "x" { }`,
	} {
		if _, err := ParseBCL([]byte(bad)); !errors.Is(err, api.ErrWorkflowInvalid) {
			t.Fatalf("bad BCL accepted or wrong error: %s -> %v", bad, err)
		}
	}
}

func TestWorkflowDurableReload(t *testing.T) {
	ctx := context.Background()
	kv := operation.NewMemKV()
	var log []string
	reg := testRegistry(t, false, &log)
	svc := NewService(WithRegistry(reg), WithKV(kv))
	if _, err := svc.DefineBCL([]byte(orderBCL)); err != nil {
		t.Fatal(err)
	}
	inst, err := svc.Start(ctx, "order", 1, nil, "durable-1")
	if err != nil || inst.Status != api.WorkflowCompleted {
		t.Fatalf("start: %+v %v", inst, err)
	}
	svc2 := NewService(WithRegistry(reg), WithKV(kv))
	if err := svc2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	got, ok := svc2.Get(inst.ID)
	if !ok || got.Status != api.WorkflowCompleted {
		t.Fatalf("reload: %+v %v", got, ok)
	}
	if _, ok := svc2.Definition("order", 1); !ok {
		t.Fatal("definition not reloaded")
	}
}
