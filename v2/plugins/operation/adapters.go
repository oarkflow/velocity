package operation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/oarkflow/velocity/v2/api"
)

// HTTPHandler dispatches POST /<operation> with a JSON object body.
// Headers: X-Tenant, X-Actor, Idempotency-Key, X-Capabilities (comma list).
func HTTPHandler(reg api.OperationRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		var input map[string]any
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if len(body) > 0 {
			if err := json.Unmarshal(body, &input); err != nil {
				http.Error(w, "invalid JSON body", http.StatusBadRequest)
				return
			}
		}
		var caps []string
		if h := r.Header.Get("X-Capabilities"); h != "" {
			caps = strings.Split(h, ",")
		}
		res, err := reg.Dispatch(r.Context(), api.OperationCall{
			Name: name, Input: input, Source: "http",
			Tenant: r.Header.Get("X-Tenant"), Actor: r.Header.Get("X-Actor"),
			IdempotencyKey: r.Header.Get("Idempotency-Key"), Capabilities: caps,
		})
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			status := http.StatusInternalServerError
			switch {
			case errors.Is(err, api.ErrOperationNotFound):
				status = http.StatusNotFound
			case errors.Is(err, api.ErrOperationInvalid):
				status = http.StatusBadRequest
			case errors.Is(err, api.ErrOperationVetoed), errors.Is(err, api.ErrOperationForbidden):
				status = http.StatusForbidden
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(res.Output)
	})
}

// RunCLI dispatches args[0] as operation name with args[1] as optional
// JSON-object input, writing JSON output to out. Returns a process exit
// code (0 ok, 1 dispatch error, 2 usage).
func RunCLI(ctx context.Context, reg api.OperationRegistry, args []string, out io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(out, "usage: <operation> [json-input]")
		return 2
	}
	var input map[string]any
	if len(args) > 1 {
		if err := json.Unmarshal([]byte(args[1]), &input); err != nil {
			fmt.Fprintln(out, "invalid JSON input:", err)
			return 2
		}
	}
	res, err := reg.Dispatch(ctx, api.OperationCall{Name: args[0], Input: input, Source: "cli"})
	if err != nil {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res.Output)
	return 0
}

// CronAdapter returns a scheduler fire function dispatching name.
func CronAdapter(reg api.OperationRegistry, name string, input map[string]any, tenant string) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := reg.Dispatch(ctx, api.OperationCall{Name: name, Input: input, Tenant: tenant, Source: "cron"})
		return err
	}
}

// QueueAdapter returns a queue worker handler dispatching msg.Operation
// (or fallback) with msg.Payload.
func QueueAdapter(reg api.OperationRegistry, fallback string) func(context.Context, api.QueueMessage) error {
	return func(ctx context.Context, msg api.QueueMessage) error {
		name := msg.Operation
		if name == "" {
			name = fallback
		}
		_, err := reg.Dispatch(ctx, api.OperationCall{Name: name, Input: msg.Payload,
			Tenant: msg.Tenant, Source: "queue", IdempotencyKey: msg.IdempotencyKey})
		return err
	}
}

// WorkflowAdapter dispatches one workflow step through the registry.
func WorkflowAdapter(reg api.OperationRegistry) func(context.Context, string, map[string]any, string) (map[string]any, error) {
	return func(ctx context.Context, op string, input map[string]any, idem string) (map[string]any, error) {
		res, err := reg.Dispatch(ctx, api.OperationCall{Name: op, Input: input, Source: "workflow", IdempotencyKey: idem})
		return res.Output, err
	}
}

// WebhookAdapter dispatches an inbound webhook event to an operation.
func WebhookAdapter(reg api.OperationRegistry, operation string) func(context.Context, string, map[string]any) error {
	return func(ctx context.Context, event string, payload map[string]any) error {
		in := map[string]any{"event": event, "payload": payload}
		_, err := reg.Dispatch(ctx, api.OperationCall{Name: operation, Input: in, Source: "webhook"})
		return err
	}
}

// SQLTableFunctionAdapter exposes an operation as a SQL table-function
// shape: args in, rows out. The SQL scope's vtab/function registry (in
// api/sql.go) can register this func once it lands; until then callers
// invoke it directly. Output rows come from output["rows"] ([]any of
// objects) or the whole output as a single row.
func SQLTableFunctionAdapter(reg api.OperationRegistry, operation string) func(context.Context, map[string]any) ([]map[string]any, error) {
	return func(ctx context.Context, args map[string]any) ([]map[string]any, error) {
		res, err := reg.Dispatch(ctx, api.OperationCall{Name: operation, Input: args, Source: "sql"})
		if err != nil {
			return nil, err
		}
		if raw, ok := res.Output["rows"].([]any); ok {
			rows := make([]map[string]any, 0, len(raw))
			for _, r := range raw {
				m, ok := r.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%w: rows must be objects", api.ErrOperationInvalid)
				}
				rows = append(rows, m)
			}
			return rows, nil
		}
		return []map[string]any{res.Output}, nil
	}
}
