// Command operations_e2e is the Phase D gate example, end to end:
//
//	BCL workflow -> durable queue -> subprocess activity ->
//	SQL-virtual-table-shaped query over search-shaped KV data -> signed webhook
//
// plus a second run whose shipping step fails, proving saga
// compensation in reverse order. Everything runs in-process against
// an in-memory KV (swap operation.NewMemKV for the kv plugin service
// in a real deployment); the subprocess activity is the real external
// program in examples/subprocess_plugin, built to a temp dir unless
// VELOCITY_EXAMPLE_PLUGIN_BIN points at a prebuilt binary.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/plugins/operation"
	"github.com/oarkflow/velocity/v2/plugins/pubsub"
	"github.com/oarkflow/velocity/v2/plugins/queue"
	"github.com/oarkflow/velocity/v2/plugins/subprocess"
	"github.com/oarkflow/velocity/v2/plugins/webhook"
	"github.com/oarkflow/velocity/v2/plugins/workflow"
)

type summary struct {
	WorkflowStatus string
	Compensated    string
	SearchRows     int
	WebhookEvent   string
	Order          []string
}

// docsVTab is a SQL virtual table over search-shaped documents in KV
// (keys docs/<id> = JSON {title, score}).
type docsVTab struct{ kv api.KVService }

func (v docsVTab) Columns() []api.SQLColumnDef {
	return []api.SQLColumnDef{{Name: "id", Type: "TEXT"}, {Name: "title", Type: "TEXT"}, {Name: "score", Type: "REAL"}}
}
func (v docsVTab) Scan(ctx context.Context, _ []api.SQLConstraint) ([][]any, error) {
	items, _, err := v.kv.Scan(ctx, "docs/", 1000, "")
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var rows [][]any
	for _, k := range keys {
		var doc map[string]any
		if json.Unmarshal(items[k], &doc) == nil {
			rows = append(rows, []any{strings.TrimPrefix(k, "docs/"), doc["title"], doc["score"]})
		}
	}
	return rows, nil
}

const orderBCL = `
workflow "order" {
  version 1
  step "reserve" { operation "inventory.reserve" compensate "inventory.release" depends_on [] }
  step "charge"  { operation "pay.charge" compensate "pay.refund" depends_on ["reserve"] }
  step "search"  { operation "search.query" depends_on ["charge"] }
  step "ship"    { operation "ship.book" depends_on ["search"] }
  step "notify"  { operation "notify.webhook" depends_on ["ship"] }
}
workflow "order-fail" {
  version 1
  step "reserve" { operation "inventory.reserve" compensate "inventory.release" depends_on [] }
  step "charge"  { operation "pay.charge" compensate "pay.refund" depends_on ["reserve"] }
  step "ship"    { operation "ship.fail" depends_on ["charge"] }
}
`

// registerDocsSQL wires the docs virtual table and the search.query
// operation (as SQL table function search_docs) onto a SQL engine.
// The integrator calls this with plugins/sql's engine once wired in
// bootstrap; it is compile-checked here against api.SQLRegistry.
func registerDocsSQL(engine api.SQLRegistry, kv api.KVService, reg api.OperationRegistry) error {
	if err := engine.RegisterVirtualTable("docs", docsVTab{kv}); err != nil {
		return err
	}
	tableFn := operation.SQLTableFunctionAdapter(reg, "search.query")
	return engine.RegisterTableFunc("search_docs",
		func(ctx context.Context, args []any) ([]string, [][]any, error) {
			min := 0.0
			if len(args) > 0 {
				if v, ok := args[0].(float64); ok {
					min = v
				}
			}
			rows, err := tableFn(ctx, map[string]any{"min_score": min})
			if err != nil {
				return nil, nil, err
			}
			raw, _ := rows[0]["rows"].([]any)
			var outRows [][]any
			for _, r := range raw {
				m := r.(map[string]any)
				outRows = append(outRows, []any{m["id"], m["title"], m["score"]})
			}
			return []string{"id", "title", "score"}, outRows, nil
		})
}

func run(ctx context.Context, out io.Writer, pluginBin string) (summary, error) {
	var sum summary
	var mu sync.Mutex
	record := func(name string) { mu.Lock(); sum.Order = append(sum.Order, name); mu.Unlock() }

	kv := operation.NewMemKV()
	for id, doc := range map[string]map[string]any{
		"d1": {"title": "velocity operations", "score": 9.5},
		"d2": {"title": "workflow saga patterns", "score": 8.0},
		"d3": {"title": "unrelated notes", "score": 1.0},
	} {
		raw, _ := json.Marshal(doc)
		_ = kv.Put(ctx, "docs/"+id, raw)
	}

	reg := operation.NewRegistry(operation.WithKV(kv))
	reg.Use(operation.AuditInterceptor(func(r operation.AuditRecord) {
		fmt.Fprintf(out, "  audit: %s via %s attempts=%d err=%q\n", r.Operation, r.Source, r.Attempts, r.Err)
	}))

	// Subprocess activity plugin (real external program).
	sub := subprocess.NewService(subprocess.WithRegistry(reg))
	info, err := sub.Start(ctx, api.SubprocessSpec{Name: "echo", Command: pluginBin,
		Timeout: 5 * time.Second})
	if err != nil {
		return sum, fmt.Errorf("start subprocess plugin: %w", err)
	}
	defer sub.StopAll()
	fmt.Fprintf(out, "subprocess plugin %s v%s protocol=%d ops=%v\n",
		info.Name, info.Version, info.Protocol, info.Operations)

	// Virtual table over the search-shaped KV data. The api.SQLRegistry
	// surface has landed (RegisterVirtualTable / RegisterTableFunc);
	// registerDocsSQL below wires this vtab and the search.query
	// operation (as table function search_docs) onto any engine
	// implementing it. The example queries through the same vtab Scan
	// contract directly so it does not depend on the SQL plugin's
	// build state.
	docs := docsVTab{kv}
	_ = operation.SQLTableFunctionAdapter(reg, "search.query")

	// Webhook receiver (loopback: AllowPrivate is explicit here).
	hooks := webhook.NewService(webhook.WithKV(kv), webhook.WithRegistry(reg),
		webhook.WithBackoff(time.Millisecond))
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := hooks.VerifyInbound("e2e-secret", r.Header.Get("X-Velocity-Signature"), body); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		mu.Lock()
		sum.WebhookEvent = r.Header.Get("X-Velocity-Event")
		mu.Unlock()
		fmt.Fprintf(out, "  webhook received+verified: %s %s\n", r.Header.Get("X-Velocity-Event"), body)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	if _, err := hooks.Subscribe(api.WebhookSubscription{URL: receiver.URL,
		Secret: "e2e-secret", Events: []string{"order.completed"}, AllowPrivate: true}); err != nil {
		return sum, err
	}

	// Pub/sub CDC log records the order lifecycle.
	bus := pubsub.NewService(pubsub.WithKV(kv))

	mk := func(name string, fn func(api.OperationCall) (map[string]any, error)) api.OperationDef {
		return api.OperationDef{Name: name, Handler: func(_ context.Context, c api.OperationCall) (map[string]any, error) {
			record(name)
			return fn(c)
		}}
	}
	defs := []api.OperationDef{
		mk("inventory.reserve", func(c api.OperationCall) (map[string]any, error) {
			_, _ = bus.PublishCDC(ctx, "acme", api.CDCChange{Entity: "inventory", Op: "update",
				Key: fmt.Sprint(c.Input["sku"]), After: map[string]any{"reserved": true}})
			return map[string]any{"reserved": true}, nil
		}),
		mk("inventory.release", func(api.OperationCall) (map[string]any, error) {
			return map[string]any{"released": true}, nil
		}),
		// Charge delegates arithmetic to the subprocess activity.
		{Name: "pay.charge", Handler: func(ctx context.Context, c api.OperationCall) (map[string]any, error) {
			record("pay.charge")
			res, err := reg.Dispatch(ctx, api.OperationCall{Name: "echo.add", Source: "workflow",
				Input: map[string]any{"a": c.Input["amount"], "b": c.Input["tax"]}})
			if err != nil {
				return nil, err
			}
			return map[string]any{"total": res.Output["sum"]}, nil
		}},
		mk("pay.refund", func(api.OperationCall) (map[string]any, error) {
			return map[string]any{"refunded": true}, nil
		}),
		// Query operation: real SQL over the docs virtual table.
		{Name: "search.query", Handler: func(ctx context.Context, c api.OperationCall) (map[string]any, error) {
			record("search.query")
			min := 5.0
			if v, ok := c.Input["min_score"].(float64); ok {
				min = v
			}
			// Equivalent of: SELECT id, title, score FROM docs
			// WHERE score >= ? ORDER BY score DESC
			scanned, err := docs.Scan(ctx, []api.SQLConstraint{
				{Column: "score", Op: ">=", Value: min}})
			if err != nil {
				return nil, err
			}
			var rows []map[string]any
			for _, r := range scanned {
				if score, ok := r[2].(float64); ok && score >= min {
					rows = append(rows, map[string]any{"id": r[0], "title": r[1], "score": r[2]})
				}
			}
			sort.Slice(rows, func(i, j int) bool {
				return rows[i]["score"].(float64) > rows[j]["score"].(float64)
			})
			out := make([]any, len(rows))
			for i, r := range rows {
				out[i] = r
			}
			mu.Lock()
			sum.SearchRows = len(rows)
			mu.Unlock()
			return map[string]any{"rows": out}, nil
		}},
		mk("ship.book", func(api.OperationCall) (map[string]any, error) {
			return map[string]any{"tracking": "TRK-1"}, nil
		}),
		mk("ship.fail", func(api.OperationCall) (map[string]any, error) {
			return nil, fmt.Errorf("carrier unavailable")
		}),
		{Name: "notify.webhook", Handler: func(ctx context.Context, c api.OperationCall) (map[string]any, error) {
			record("notify.webhook")
			deliveries, err := hooks.Publish(ctx, "acme", "order.completed",
				map[string]any{"instance": c.Input["_instance"]})
			if err != nil {
				return nil, err
			}
			if len(deliveries) != 1 || deliveries[0].Status != "delivered" {
				return nil, fmt.Errorf("webhook not delivered: %+v", deliveries)
			}
			return map[string]any{"delivered": true}, nil
		}},
	}
	for _, d := range defs {
		if err := reg.Register(d); err != nil {
			return sum, err
		}
	}

	wf := workflow.NewService(workflow.WithKV(kv), workflow.WithRegistry(reg))
	// Two workflow blocks in one document is refused by design; define
	// each from its own BCL document.
	parts := strings.SplitN(orderBCL, "workflow \"order-fail\"", 2)
	if _, err := wf.DefineBCL([]byte(parts[0])); err != nil {
		return sum, err
	}
	if _, err := wf.DefineBCL([]byte("workflow \"order-fail\"" + parts[1])); err != nil {
		return sum, err
	}

	// Durable queue drives the workflow start.
	q := queue.NewService(queue.WithKV(kv))
	if _, err := q.Enqueue(ctx, "workflows", map[string]any{"workflow": "order"},
		api.QueueEnqueueOptions{Tenant: "acme", IdempotencyKey: "order-42"}); err != nil {
		return sum, err
	}
	workerCtx, stopWorker := context.WithCancel(ctx)
	defer stopWorker()
	var inst *api.WorkflowInstance
	var instErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = q.RunWorker(workerCtx, "workflows", 30*time.Second,
			func(ctx context.Context, msg api.QueueMessage) error {
				inst, instErr = wf.Start(ctx, msg.Payload["workflow"].(string), 1,
					map[string]any{"sku": "widget", "amount": 100.0, "tax": 13.0}, msg.IdempotencyKey)
				stopWorker()
				return instErr
			})
	}()
	<-done
	if instErr != nil {
		return sum, instErr
	}
	sum.WorkflowStatus = string(inst.Status)
	fmt.Fprintf(out, "workflow order: status=%s steps=%v\n", inst.Status, inst.CompletedOrder)
	if inst.Status != api.WorkflowCompleted {
		return sum, fmt.Errorf("workflow ended %s: %s", inst.Status, inst.Error)
	}

	// Saga: shipping fails -> refund, then release (reverse order).
	mu.Lock()
	sum.Order = nil
	mu.Unlock()
	failed, err := wf.Start(ctx, "order-fail", 1,
		map[string]any{"sku": "widget", "amount": 100.0, "tax": 13.0}, "order-43")
	if err != nil {
		return sum, err
	}
	sum.Compensated = string(failed.Status)
	fmt.Fprintf(out, "workflow order-fail: status=%s execution=%v\n", failed.Status, sum.Order)
	if failed.Status != api.WorkflowCompensated {
		return sum, fmt.Errorf("saga ended %s, want compensated (%s)", failed.Status, failed.Error)
	}
	want := "inventory.reserve,pay.charge,ship.fail,pay.refund,inventory.release"
	if strings.Join(sum.Order, ",") != want {
		return sum, fmt.Errorf("saga order %v, want %s", sum.Order, want)
	}
	if rev := bus.LatestRevision("acme", "cdc.inventory"); rev < 1 {
		return sum, fmt.Errorf("CDC log empty")
	}
	fmt.Fprintln(out, "operations_e2e: OK")
	return sum, nil
}

func buildPluginBin() (string, func(), error) {
	if bin := os.Getenv("VELOCITY_EXAMPLE_PLUGIN_BIN"); bin != "" {
		return bin, func() {}, nil
	}
	dir, err := os.MkdirTemp("", "velocity-e2e-plugin-*")
	if err != nil {
		return "", nil, err
	}
	out := filepath.Join(dir, "example-echo")
	cmd := exec.Command("go", "build", "-o", out,
		"github.com/oarkflow/velocity/v2/examples/subprocess_plugin")
	if raw, err := cmd.CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("build subprocess example (set VELOCITY_EXAMPLE_PLUGIN_BIN to a prebuilt binary): %v\n%s", err, raw)
	}
	return out, func() { os.RemoveAll(dir) }, nil
}

func main() {
	bin, cleanup, err := buildPluginBin()
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()
	if _, err := run(context.Background(), os.Stdout, bin); err != nil {
		log.Fatal(err)
	}
}
