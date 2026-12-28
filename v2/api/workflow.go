package api

import (
	"context"
	"errors"
	"time"
)

var (
	ErrWorkflowNotFound = errors.New("workflow: not found")
	ErrWorkflowInvalid  = errors.New("workflow: invalid definition")
	ErrWorkflowState    = errors.New("workflow: invalid state for request")
)

type WorkflowStatus string

const (
	WorkflowRunning         WorkflowStatus = "running"
	WorkflowWaitingApproval WorkflowStatus = "waiting_approval"
	WorkflowWaitingSignal   WorkflowStatus = "waiting_signal"
	WorkflowCompleted       WorkflowStatus = "completed"
	WorkflowFailed          WorkflowStatus = "failed"
	WorkflowCompensated     WorkflowStatus = "compensated"
)

// WorkflowStepDef is one DAG node. Kind: operation (default), timer,
// approval, signal, workflow (child workflow named by Workflow).
type WorkflowStepDef struct {
	Name       string
	Kind       string
	Operation  string
	Compensate string // operation run (reverse order) on saga failure
	Workflow   string // child workflow name for kind=workflow
	Signal     string // signal name for kind=signal
	DependsOn  []string
	Input      map[string]any
	Retries    int
	Backoff    time.Duration
	Timeout    time.Duration
	Wait       time.Duration // kind=timer
}

// WorkflowDefinition is a versioned DAG.
type WorkflowDefinition struct {
	Name    string
	Version int
	Steps   []WorkflowStepDef
}

// WorkflowStepState is the durable per-step record.
type WorkflowStepState struct {
	Name       string
	Status     string // pending|running|completed|failed|compensated|waiting
	Attempts   int
	Output     map[string]any
	Error      string
	StartedAt  time.Time
	FinishedAt time.Time
}

// WorkflowInstance is one durable execution.
type WorkflowInstance struct {
	ID             string
	Name           string
	Version        int
	Status         WorkflowStatus
	Input          map[string]any
	Output         map[string]any
	Steps          map[string]*WorkflowStepState
	CompletedOrder []string
	Signals        map[string]map[string]any
	Approvals      map[string]bool
	IdempotencyKey string
	Error          string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// WorkflowService is provided by plugins/workflow as "workflow".
type WorkflowService interface {
	Define(def WorkflowDefinition) error
	// DefineBCL parses a BCL workflow definition (see docs/OPERATIONS.md).
	DefineBCL(src []byte) (WorkflowDefinition, error)
	Definition(name string, version int) (WorkflowDefinition, bool)
	// Start runs until completion, failure/compensation, or a
	// waiting approval/signal step. Same idempotency key returns the
	// existing instance without re-running.
	Start(ctx context.Context, name string, version int, input map[string]any, idempotencyKey string) (*WorkflowInstance, error)
	Resume(ctx context.Context, instanceID string) (*WorkflowInstance, error)
	Approve(ctx context.Context, instanceID, step string, approved bool) (*WorkflowInstance, error)
	Signal(ctx context.Context, instanceID, signal string, payload map[string]any) (*WorkflowInstance, error)
	Get(instanceID string) (*WorkflowInstance, bool)
	List() []*WorkflowInstance
}
