package api

import (
	"context"
	"errors"
	"time"
)

// Operation platform (Phase D): one typed registry every surface
// (HTTP, CLI, cron, queue, workflow, webhook, SQL table-function)
// dispatches through, with a veto-capable interceptor chain.

var (
	ErrOperationNotFound  = errors.New("operation: not found")
	ErrOperationVetoed    = errors.New("operation: vetoed by interceptor")
	ErrOperationInvalid   = errors.New("operation: invalid input")
	ErrOperationForbidden = errors.New("operation: missing required capability")
)

// OperationField is one field of a JSON-schema-lite operation schema.
type OperationField struct {
	Name     string
	Type     string // string|number|integer|boolean|object|array|any
	Required bool
	Enum     []any
}

// OperationSchema validates an operation input/output map.
type OperationSchema struct {
	Fields []OperationField
	// Strict rejects fields not declared in Fields.
	Strict bool
}

// OperationRetryPolicy bounds dispatch retries with exponential backoff.
type OperationRetryPolicy struct {
	MaxAttempts int           // total attempts incl. first; <=1 means no retry
	Backoff     time.Duration // initial backoff, doubled per attempt
	MaxBackoff  time.Duration
}

// OperationCall is one dispatch request.
type OperationCall struct {
	ID             string // caller- or registry-assigned unique id
	Name           string
	Input          map[string]any
	Tenant         string
	Actor          string
	Source         string // http|cli|cron|queue|workflow|webhook|sql|direct
	Capabilities   []string
	IdempotencyKey string
	Metadata       map[string]string
}

// OperationResult is the outcome of a successful dispatch.
type OperationResult struct {
	CallID   string
	Name     string
	Output   map[string]any
	Attempts int
	// Deduplicated is true when an idempotency-key replay returned the
	// stored result without re-running the handler.
	Deduplicated bool
	Duration     time.Duration
}

// OperationHandler implements an operation.
type OperationHandler func(ctx context.Context, call OperationCall) (map[string]any, error)

// OperationDef declares a typed operation.
type OperationDef struct {
	Name         string
	Description  string
	Input        OperationSchema
	Output       OperationSchema
	Timeout      time.Duration
	Retry        OperationRetryPolicy
	Capabilities []string // capabilities a caller must hold
	// IdempotencyField names an input field used as the idempotency key
	// when the call itself carries none.
	IdempotencyField string
	Handler          OperationHandler
}

// OperationNext continues the interceptor chain.
type OperationNext func(ctx context.Context, call OperationCall) (OperationResult, error)

// OperationInterceptor may observe, mutate, or veto (return an error
// wrapping ErrOperationVetoed without calling next) a dispatch.
type OperationInterceptor func(ctx context.Context, call OperationCall, next OperationNext) (OperationResult, error)

// OperationRegistry is the service plugins/operation provides as
// "operation".
type OperationRegistry interface {
	Register(def OperationDef) error
	Dispatch(ctx context.Context, call OperationCall) (OperationResult, error)
	Get(name string) (OperationDef, bool)
	List() []OperationDef
	Use(interceptor OperationInterceptor)
}
