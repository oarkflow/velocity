package operation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Registry is the in-process Operation registry. Idempotency records are
// kept in memory and, when a KV is configured, persisted under ops/idem/.
type Registry struct {
	mu           sync.RWMutex
	ops          map[string]api.OperationDef
	interceptors []api.OperationInterceptor
	idem         map[string]api.OperationResult
	kv           api.KVService
	now          func() time.Time
	sleep        func(time.Duration)
}

type RegistryOption func(*Registry)

func WithKV(kv api.KVService) RegistryOption { return func(r *Registry) { r.kv = kv } }
func WithClock(now func() time.Time) RegistryOption {
	return func(r *Registry) {
		if now != nil {
			r.now = now
		}
	}
}

func NewRegistry(opts ...RegistryOption) *Registry {
	r := &Registry{ops: map[string]api.OperationDef{}, idem: map[string]api.OperationResult{},
		now: time.Now, sleep: time.Sleep}
	for _, o := range opts {
		o(r)
	}
	return r
}

func (r *Registry) Register(def api.OperationDef) error {
	if def.Name == "" || def.Handler == nil {
		return fmt.Errorf("%w: operation needs name and handler", api.ErrOperationInvalid)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.ops[def.Name]; dup {
		return fmt.Errorf("%w: operation %q already registered", api.ErrOperationInvalid, def.Name)
	}
	r.ops[def.Name] = def
	return nil
}

func (r *Registry) Get(name string) (api.OperationDef, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.ops[name]
	return d, ok
}

func (r *Registry) List() []api.OperationDef {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]api.OperationDef, 0, len(r.ops))
	for _, d := range r.ops {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *Registry) Use(i api.OperationInterceptor) {
	if i == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.interceptors = append(r.interceptors, i)
}

func validateSchema(schema api.OperationSchema, m map[string]any, what string) error {
	declared := map[string]api.OperationField{}
	for _, f := range schema.Fields {
		declared[f.Name] = f
		v, present := m[f.Name]
		if f.Required && (!present || v == nil) {
			return fmt.Errorf("%w: %s missing required field %q", api.ErrOperationInvalid, what, f.Name)
		}
		if !present || v == nil {
			continue
		}
		if !typeMatches(f.Type, v) {
			return fmt.Errorf("%w: %s field %q wants %s, got %T", api.ErrOperationInvalid, what, f.Name, f.Type, v)
		}
		if len(f.Enum) > 0 {
			ok := false
			for _, e := range f.Enum {
				if fmt.Sprint(e) == fmt.Sprint(v) {
					ok = true
				}
			}
			if !ok {
				return fmt.Errorf("%w: %s field %q=%v not in enum", api.ErrOperationInvalid, what, f.Name, v)
			}
		}
	}
	if schema.Strict {
		for k := range m {
			if _, ok := declared[k]; !ok {
				return fmt.Errorf("%w: %s has undeclared field %q", api.ErrOperationInvalid, what, k)
			}
		}
	}
	return nil
}

func typeMatches(t string, v any) bool {
	switch t {
	case "", "any":
		return true
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		switch v.(type) {
		case []any, []string:
			return true
		}
		return false
	case "number":
		switch v.(type) {
		case float64, float32, int, int64, int32, json.Number:
			return true
		}
		return false
	case "integer":
		switch n := v.(type) {
		case int, int64, int32:
			return true
		case float64:
			return n == float64(int64(n))
		case json.Number:
			_, err := n.Int64()
			return err == nil
		}
		return false
	}
	return false
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (r *Registry) Dispatch(ctx context.Context, call api.OperationCall) (api.OperationResult, error) {
	if call.ID == "" {
		call.ID = newID()
	}
	if call.Input == nil {
		call.Input = map[string]any{}
	}
	if call.Source == "" {
		call.Source = "direct"
	}
	r.mu.RLock()
	chain := append([]api.OperationInterceptor(nil), r.interceptors...)
	r.mu.RUnlock()
	next := func(ctx context.Context, c api.OperationCall) (api.OperationResult, error) {
		return r.execute(ctx, c)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		ic, inner := chain[i], next
		next = func(ctx context.Context, c api.OperationCall) (api.OperationResult, error) {
			return ic(ctx, c, inner)
		}
	}
	return next(ctx, call)
}

func (r *Registry) execute(ctx context.Context, call api.OperationCall) (api.OperationResult, error) {
	def, ok := r.Get(call.Name)
	if !ok {
		return api.OperationResult{}, fmt.Errorf("%w: %q", api.ErrOperationNotFound, call.Name)
	}
	for _, need := range def.Capabilities {
		held := false
		for _, have := range call.Capabilities {
			if have == need {
				held = true
			}
		}
		if !held {
			return api.OperationResult{}, fmt.Errorf("%w: %q requires %q", api.ErrOperationForbidden, call.Name, need)
		}
	}
	if err := validateSchema(def.Input, call.Input, "input"); err != nil {
		return api.OperationResult{}, err
	}
	idemKey := call.IdempotencyKey
	if idemKey == "" && def.IdempotencyField != "" {
		if v, ok := call.Input[def.IdempotencyField].(string); ok {
			idemKey = v
		}
	}
	if idemKey != "" {
		if prev, found := r.idemLookup(ctx, call.Name, idemKey); found {
			prev.Deduplicated = true
			return prev, nil
		}
	}
	attempts := def.Retry.MaxAttempts
	if attempts < 1 {
		attempts = 1
	}
	backoff := def.Retry.Backoff
	start := r.now()
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		hctx := ctx
		var cancel context.CancelFunc
		if def.Timeout > 0 {
			hctx, cancel = context.WithTimeout(ctx, def.Timeout)
		}
		out, err := def.Handler(hctx, call)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			if out == nil {
				out = map[string]any{}
			}
			if verr := validateSchema(def.Output, out, "output"); verr != nil {
				return api.OperationResult{}, verr
			}
			res := api.OperationResult{CallID: call.ID, Name: call.Name, Output: out,
				Attempts: attempt, Duration: r.now().Sub(start)}
			if idemKey != "" {
				r.idemStore(ctx, call.Name, idemKey, res)
			}
			return res, nil
		}
		lastErr = err
		if attempt < attempts && backoff > 0 {
			r.sleep(backoff)
			backoff *= 2
			if def.Retry.MaxBackoff > 0 && backoff > def.Retry.MaxBackoff {
				backoff = def.Retry.MaxBackoff
			}
		}
	}
	return api.OperationResult{CallID: call.ID, Name: call.Name, Attempts: attempts,
		Duration: r.now().Sub(start)}, lastErr
}

func idemKVKey(op, key string) string { return "ops/idem/" + op + "/" + key }

func (r *Registry) idemLookup(ctx context.Context, op, key string) (api.OperationResult, bool) {
	r.mu.RLock()
	res, ok := r.idem[op+"\x00"+key]
	r.mu.RUnlock()
	if ok {
		return res, true
	}
	if r.kv != nil {
		if raw, found, err := r.kv.Get(ctx, idemKVKey(op, key)); err == nil && found {
			var stored api.OperationResult
			if json.Unmarshal(raw, &stored) == nil {
				r.mu.Lock()
				r.idem[op+"\x00"+key] = stored
				r.mu.Unlock()
				return stored, true
			}
		}
	}
	return api.OperationResult{}, false
}

func (r *Registry) idemStore(ctx context.Context, op, key string, res api.OperationResult) {
	r.mu.Lock()
	r.idem[op+"\x00"+key] = res
	r.mu.Unlock()
	if r.kv != nil {
		if raw, err := json.Marshal(res); err == nil {
			_ = r.kv.Put(ctx, idemKVKey(op, key), raw)
		}
	}
}

var _ api.OperationRegistry = (*Registry)(nil)
