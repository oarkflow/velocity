package operation

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// AuthInterceptor vetoes calls whose actor/capabilities fail check.
// check returns false to veto. A nil check vetoes anonymous actors.
func AuthInterceptor(check func(call api.OperationCall) bool) api.OperationInterceptor {
	return func(ctx context.Context, call api.OperationCall, next api.OperationNext) (api.OperationResult, error) {
		ok := call.Actor != ""
		if check != nil {
			ok = check(call)
		}
		if !ok {
			return api.OperationResult{}, fmt.Errorf("%w: auth denied for %q", api.ErrOperationVetoed, call.Name)
		}
		return next(ctx, call)
	}
}

// QuotaInterceptor vetoes once limit dispatches per tenant+operation
// have succeeded/been attempted within the process.
func QuotaInterceptor(limit int) api.OperationInterceptor {
	var mu sync.Mutex
	counts := map[string]int{}
	return func(ctx context.Context, call api.OperationCall, next api.OperationNext) (api.OperationResult, error) {
		mu.Lock()
		key := call.Tenant + "\x00" + call.Name
		if limit > 0 && counts[key] >= limit {
			mu.Unlock()
			return api.OperationResult{}, fmt.Errorf("%w: quota exceeded for %q", api.ErrOperationVetoed, call.Name)
		}
		counts[key]++
		mu.Unlock()
		return next(ctx, call)
	}
}

// RateLimitInterceptor is a per-tenant+operation token bucket.
func RateLimitInterceptor(perSecond float64, burst int) api.OperationInterceptor {
	type bucket struct {
		tokens float64
		last   time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}
	if burst < 1 {
		burst = 1
	}
	return func(ctx context.Context, call api.OperationCall, next api.OperationNext) (api.OperationResult, error) {
		mu.Lock()
		key := call.Tenant + "\x00" + call.Name
		b, ok := buckets[key]
		now := time.Now()
		if !ok {
			b = &bucket{tokens: float64(burst), last: now}
			buckets[key] = b
		}
		b.tokens += now.Sub(b.last).Seconds() * perSecond
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.last = now
		if b.tokens < 1 {
			mu.Unlock()
			return api.OperationResult{}, fmt.Errorf("%w: rate limited %q", api.ErrOperationVetoed, call.Name)
		}
		b.tokens--
		mu.Unlock()
		return next(ctx, call)
	}
}

// AuditRecord is one audit-log entry.
type AuditRecord struct {
	CallID, Operation, Tenant, Actor, Source string
	Attempts                                 int
	Err                                      string
	At                                       time.Time
}

// AuditInterceptor appends a record for every dispatch (incl. vetoes
// downstream of it) via sink.
func AuditInterceptor(sink func(AuditRecord)) api.OperationInterceptor {
	return func(ctx context.Context, call api.OperationCall, next api.OperationNext) (api.OperationResult, error) {
		res, err := next(ctx, call)
		if sink != nil {
			rec := AuditRecord{CallID: call.ID, Operation: call.Name, Tenant: call.Tenant,
				Actor: call.Actor, Source: call.Source, Attempts: res.Attempts, At: time.Now()}
			if err != nil {
				rec.Err = err.Error()
			}
			sink(rec)
		}
		return res, err
	}
}

// TracingInterceptor reports span start/end via hook (wire to OTel or
// any tracer at the composition root; no tracing dep forced here).
func TracingInterceptor(hook func(ctx context.Context, call api.OperationCall) (context.Context, func(error))) api.OperationInterceptor {
	return func(ctx context.Context, call api.OperationCall, next api.OperationNext) (api.OperationResult, error) {
		if hook == nil {
			return next(ctx, call)
		}
		ctx2, end := hook(ctx, call)
		res, err := next(ctx2, call)
		if end != nil {
			end(err)
		}
		return res, err
	}
}
