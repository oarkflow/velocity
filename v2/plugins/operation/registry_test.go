package operation

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func echoDef() api.OperationDef {
	return api.OperationDef{Name: "echo",
		Input:  api.OperationSchema{Strict: true, Fields: []api.OperationField{{Name: "msg", Type: "string", Required: true}}},
		Output: api.OperationSchema{Fields: []api.OperationField{{Name: "msg", Type: "string", Required: true}}},
		Handler: func(_ context.Context, c api.OperationCall) (map[string]any, error) {
			return map[string]any{"msg": c.Input["msg"]}, nil
		}}
}

func TestDispatchSchemaIdempotencyVetoRetry(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry(WithKV(NewMemKV()))
	calls := 0
	def := echoDef()
	orig := def.Handler
	def.Handler = func(c context.Context, call api.OperationCall) (map[string]any, error) {
		calls++
		return orig(c, call)
	}
	if err := reg.Register(def); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(def); err == nil {
		t.Fatal("duplicate register accepted")
	}
	if _, err := reg.Dispatch(ctx, api.OperationCall{Name: "echo", Input: map[string]any{}}); !errors.Is(err, api.ErrOperationInvalid) {
		t.Fatalf("missing field: %v", err)
	}
	if _, err := reg.Dispatch(ctx, api.OperationCall{Name: "echo", Input: map[string]any{"msg": "x", "extra": 1}}); !errors.Is(err, api.ErrOperationInvalid) {
		t.Fatalf("strict extra field: %v", err)
	}
	if _, err := reg.Dispatch(ctx, api.OperationCall{Name: "nope"}); !errors.Is(err, api.ErrOperationNotFound) {
		t.Fatalf("not found: %v", err)
	}
	r1, err := reg.Dispatch(ctx, api.OperationCall{Name: "echo", Input: map[string]any{"msg": "hi"}, IdempotencyKey: "k1"})
	if err != nil || r1.Output["msg"] != "hi" {
		t.Fatalf("dispatch: %+v %v", r1, err)
	}
	r2, _ := reg.Dispatch(ctx, api.OperationCall{Name: "echo", Input: map[string]any{"msg": "hi"}, IdempotencyKey: "k1"})
	if !r2.Deduplicated || calls != 1 {
		t.Fatalf("idempotency: dedup=%v calls=%d", r2.Deduplicated, calls)
	}

	// Retry: fails twice, succeeds third.
	attempts := 0
	_ = reg.Register(api.OperationDef{Name: "flaky",
		Retry: api.OperationRetryPolicy{MaxAttempts: 3, Backoff: time.Millisecond},
		Handler: func(context.Context, api.OperationCall) (map[string]any, error) {
			attempts++
			if attempts < 3 {
				return nil, errors.New("boom")
			}
			return map[string]any{"ok": true}, nil
		}})
	res, err := reg.Dispatch(ctx, api.OperationCall{Name: "flaky"})
	if err != nil || res.Attempts != 3 {
		t.Fatalf("retry: %+v %v", res, err)
	}

	// Capability gate + veto interceptor.
	_ = reg.Register(api.OperationDef{Name: "admin", Capabilities: []string{"admin"},
		Handler: func(context.Context, api.OperationCall) (map[string]any, error) { return map[string]any{}, nil }})
	if _, err := reg.Dispatch(ctx, api.OperationCall{Name: "admin"}); !errors.Is(err, api.ErrOperationForbidden) {
		t.Fatalf("capability: %v", err)
	}
	reg.Use(AuthInterceptor(nil))
	if _, err := reg.Dispatch(ctx, api.OperationCall{Name: "echo", Input: map[string]any{"msg": "x"}}); !errors.Is(err, api.ErrOperationVetoed) {
		t.Fatalf("veto: %v", err)
	}
}

func TestAdaptersHTTPAndCLI(t *testing.T) {
	reg := NewRegistry()
	_ = reg.Register(echoDef())
	rec := httptest.NewRecorder()
	HTTPHandler(reg).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/echo", strings.NewReader(`{"msg":"yo"}`)))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "yo") {
		t.Fatalf("http adapter: %d %s", rec.Code, rec.Body.String())
	}
	var sb strings.Builder
	if code := RunCLI(context.Background(), reg, []string{"echo", `{"msg":"cli"}`}, &sb); code != 0 || !strings.Contains(sb.String(), "cli") {
		t.Fatalf("cli adapter: %d %s", code, sb.String())
	}
	rows, err := SQLTableFunctionAdapter(reg, "echo")(context.Background(), map[string]any{"msg": "sql"})
	if err != nil || len(rows) != 1 || rows[0]["msg"] != "sql" {
		t.Fatalf("sql adapter: %v %v", rows, err)
	}
}
