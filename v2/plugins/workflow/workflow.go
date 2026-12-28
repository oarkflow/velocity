// Package workflow implements the durable workflow/activity engine
// plugin ("workflow"): BCL-defined DAGs over the operation registry
// with saga compensation, retries/backoff, timers, human approval,
// signals, child workflows, idempotent starts, versioned definitions,
// and durable instance state in KV (wf/) when wired.
//
// Execution model: Start/Resume/Approve/Signal advance the instance
// synchronously in deterministic topological order until it completes,
// fails (compensating completed steps in reverse), or parks on an
// approval/signal step. Every transition is persisted before the next
// step runs, so a crashed process resumes from KV state via Load +
// Resume without re-running completed steps (operation idempotency
// keys are instance/step scoped).
package workflow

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

type Service struct {
	mu        sync.Mutex
	defs      map[string]api.WorkflowDefinition // name\x00version
	instances map[string]*api.WorkflowInstance
	kv        api.KVService
	reg       api.OperationRegistry
	now       func() time.Time
	sleep     func(time.Duration)
}

type Option func(*Service)

func WithKV(kv api.KVService) Option              { return func(s *Service) { s.kv = kv } }
func WithRegistry(r api.OperationRegistry) Option { return func(s *Service) { s.reg = r } }
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

func NewService(opts ...Option) *Service {
	s := &Service{defs: map[string]api.WorkflowDefinition{},
		instances: map[string]*api.WorkflowInstance{}, now: time.Now, sleep: time.Sleep}
	for _, o := range opts {
		o(s)
	}
	return s
}

func newID() string                          { var b [8]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func defKey(name string, version int) string { return fmt.Sprintf("%s\x00%d", name, version) }

func (s *Service) Define(def api.WorkflowDefinition) error {
	if err := ValidateDefinition(def); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.defs[defKey(def.Name, def.Version)] = def
	if s.kv != nil {
		if raw, err := json.Marshal(def); err == nil {
			_ = s.kv.Put(context.Background(),
				fmt.Sprintf("wf/def/%s/%d", def.Name, def.Version), raw)
		}
	}
	return nil
}

func (s *Service) DefineBCL(src []byte) (api.WorkflowDefinition, error) {
	def, err := ParseBCL(src)
	if err != nil {
		return def, err
	}
	return def, s.Define(def)
}

func (s *Service) Definition(name string, version int) (api.WorkflowDefinition, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version > 0 {
		d, ok := s.defs[defKey(name, version)]
		return d, ok
	}
	var best api.WorkflowDefinition
	found := false
	for _, d := range s.defs {
		if d.Name == name && (!found || d.Version > best.Version) {
			best, found = d, true
		}
	}
	return best, found
}

func (s *Service) Load(ctx context.Context) error {
	if s.kv == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defs, _, err := s.kv.Scan(ctx, "wf/def/", 100000, "")
	if err != nil {
		return err
	}
	for _, raw := range defs {
		var d api.WorkflowDefinition
		if json.Unmarshal(raw, &d) == nil && d.Name != "" {
			s.defs[defKey(d.Name, d.Version)] = d
		}
	}
	insts, _, err := s.kv.Scan(ctx, "wf/instance/", 100000, "")
	if err != nil {
		return err
	}
	for _, raw := range insts {
		var in api.WorkflowInstance
		if json.Unmarshal(raw, &in) == nil && in.ID != "" {
			cp := in
			s.instances[in.ID] = &cp
		}
	}
	return nil
}

func (s *Service) persist(ctx context.Context, in *api.WorkflowInstance) {
	in.UpdatedAt = s.now()
	if s.kv == nil {
		return
	}
	if raw, err := json.Marshal(in); err == nil {
		_ = s.kv.Put(ctx, "wf/instance/"+in.ID, raw)
	}
}

func (s *Service) Start(ctx context.Context, name string, version int, input map[string]any, idempotencyKey string) (*api.WorkflowInstance, error) {
	def, ok := s.Definition(name, version)
	if !ok {
		return nil, fmt.Errorf("%w: definition %q v%d", api.ErrWorkflowNotFound, name, version)
	}
	s.mu.Lock()
	if idempotencyKey != "" {
		for _, in := range s.instances {
			if in.Name == name && in.IdempotencyKey == idempotencyKey {
				cp := cloneInstance(in)
				s.mu.Unlock()
				return cp, nil
			}
		}
	}
	in := &api.WorkflowInstance{ID: newID(), Name: def.Name, Version: def.Version,
		Status: api.WorkflowRunning, Input: input, Steps: map[string]*api.WorkflowStepState{},
		Signals: map[string]map[string]any{}, Approvals: map[string]bool{},
		IdempotencyKey: idempotencyKey, CreatedAt: s.now()}
	for _, step := range def.Steps {
		in.Steps[step.Name] = &api.WorkflowStepState{Name: step.Name, Status: "pending"}
	}
	s.instances[in.ID] = in
	s.persist(ctx, in)
	s.mu.Unlock()
	return s.advance(ctx, in.ID)
}

func (s *Service) Resume(ctx context.Context, instanceID string) (*api.WorkflowInstance, error) {
	return s.advance(ctx, instanceID)
}

func (s *Service) Approve(ctx context.Context, instanceID, step string, approved bool) (*api.WorkflowInstance, error) {
	s.mu.Lock()
	in, ok := s.instances[instanceID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: instance %q", api.ErrWorkflowNotFound, instanceID)
	}
	if in.Status != api.WorkflowWaitingApproval {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: instance %q is %s, not waiting_approval", api.ErrWorkflowState, instanceID, in.Status)
	}
	in.Approvals[step] = approved
	if !approved {
		// Rejection fails the step and triggers saga compensation.
		if st, ok := in.Steps[step]; ok {
			st.Status = "failed"
			st.Error = "approval rejected"
		}
	}
	in.Status = api.WorkflowRunning
	s.persist(ctx, in)
	s.mu.Unlock()
	return s.advance(ctx, instanceID)
}

func (s *Service) Signal(ctx context.Context, instanceID, signal string, payload map[string]any) (*api.WorkflowInstance, error) {
	s.mu.Lock()
	in, ok := s.instances[instanceID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: instance %q", api.ErrWorkflowNotFound, instanceID)
	}
	if in.Signals == nil {
		in.Signals = map[string]map[string]any{}
	}
	in.Signals[signal] = payload
	wasWaiting := in.Status == api.WorkflowWaitingSignal
	if wasWaiting {
		in.Status = api.WorkflowRunning
	}
	s.persist(ctx, in)
	s.mu.Unlock()
	if wasWaiting {
		return s.advance(ctx, instanceID)
	}
	got, _ := s.Get(instanceID)
	return got, nil
}

func (s *Service) Get(instanceID string) (*api.WorkflowInstance, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.instances[instanceID]
	if !ok {
		return nil, false
	}
	return cloneInstance(in), true
}

func (s *Service) List() []*api.WorkflowInstance {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*api.WorkflowInstance, 0, len(s.instances))
	for _, in := range s.instances {
		out = append(out, cloneInstance(in))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func cloneInstance(in *api.WorkflowInstance) *api.WorkflowInstance {
	raw, _ := json.Marshal(in)
	var cp api.WorkflowInstance
	_ = json.Unmarshal(raw, &cp)
	return &cp
}

func (s *Service) advance(ctx context.Context, instanceID string) (*api.WorkflowInstance, error) {
	for {
		s.mu.Lock()
		in, ok := s.instances[instanceID]
		if !ok {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: instance %q", api.ErrWorkflowNotFound, instanceID)
		}
		if in.Status == api.WorkflowCompleted || in.Status == api.WorkflowFailed ||
			in.Status == api.WorkflowCompensated {
			cp := cloneInstance(in)
			s.mu.Unlock()
			return cp, nil
		}
		def, ok := s.defs[defKey(in.Name, in.Version)]
		if !ok {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: definition %q v%d (instance pinned version)", api.ErrWorkflowNotFound, in.Name, in.Version)
		}
		order, _ := topoOrder(def)
		// A failed step (incl. rejected approval) triggers compensation.
		failed := ""
		for _, step := range order {
			if in.Steps[step.Name].Status == "failed" {
				failed = step.Name
				break
			}
		}
		if failed != "" {
			s.mu.Unlock()
			return s.compensate(ctx, instanceID, def, failed)
		}
		var next *api.WorkflowStepDef
		allDone := true
		for i := range order {
			st := in.Steps[order[i].Name]
			if st.Status == "completed" || st.Status == "compensated" {
				continue
			}
			allDone = false
			ready := true
			for _, dep := range order[i].DependsOn {
				if in.Steps[dep].Status != "completed" {
					ready = false
				}
			}
			if ready {
				next = &order[i]
				break
			}
		}
		if allDone {
			in.Status = api.WorkflowCompleted
			in.Output = map[string]any{}
			for name, st := range in.Steps {
				in.Output[name] = st.Output
			}
			s.persist(ctx, in)
			cp := cloneInstance(in)
			s.mu.Unlock()
			return cp, nil
		}
		if next == nil {
			// Dependencies unsatisfiable without a failure: loud error.
			in.Status = api.WorkflowFailed
			in.Error = "no runnable step (dependency deadlock)"
			s.persist(ctx, in)
			cp := cloneInstance(in)
			s.mu.Unlock()
			return cp, nil
		}
		step := *next
		// Parking steps.
		if step.Kind == "approval" && !in.Approvals[step.Name] {
			if _, decided := in.Approvals[step.Name]; !decided {
				in.Status = api.WorkflowWaitingApproval
				in.Steps[step.Name].Status = "waiting"
				s.persist(ctx, in)
				cp := cloneInstance(in)
				s.mu.Unlock()
				return cp, nil
			}
		}
		if step.Kind == "signal" {
			if _, got := in.Signals[step.Signal]; !got {
				in.Status = api.WorkflowWaitingSignal
				in.Steps[step.Name].Status = "waiting"
				s.persist(ctx, in)
				cp := cloneInstance(in)
				s.mu.Unlock()
				return cp, nil
			}
		}
		in.Status = api.WorkflowRunning
		st := in.Steps[step.Name]
		st.Status = "running"
		st.StartedAt = s.now()
		s.persist(ctx, in)
		input := s.stepInput(in, step)
		s.mu.Unlock()

		output, err := s.runStep(ctx, in, step, input)

		s.mu.Lock()
		in = s.instances[instanceID]
		st = in.Steps[step.Name]
		st.FinishedAt = s.now()
		if err != nil {
			st.Status = "failed"
			st.Error = err.Error()
			in.Error = fmt.Sprintf("step %q: %v", step.Name, err)
		} else {
			st.Status = "completed"
			st.Output = output
			in.CompletedOrder = append(in.CompletedOrder, step.Name)
		}
		s.persist(ctx, in)
		s.mu.Unlock()
	}
}

func (s *Service) stepInput(in *api.WorkflowInstance, step api.WorkflowStepDef) map[string]any {
	input := map[string]any{}
	for k, v := range in.Input {
		input[k] = v
	}
	for k, v := range step.Input {
		input[k] = v
	}
	outputs := map[string]any{}
	for name, st := range in.Steps {
		if st.Status == "completed" {
			outputs[name] = st.Output
		}
	}
	input["_steps"] = outputs
	input["_workflow"] = in.Name
	input["_instance"] = in.ID
	if step.Kind == "signal" {
		input["_signal"] = in.Signals[step.Signal]
	}
	return input
}

func (s *Service) runStep(ctx context.Context, in *api.WorkflowInstance, step api.WorkflowStepDef, input map[string]any) (map[string]any, error) {
	switch step.Kind {
	case "timer":
		if step.Wait > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(step.Wait):
			}
		}
		return map[string]any{"waited_ms": step.Wait.Milliseconds()}, nil
	case "approval":
		return map[string]any{"approved": true}, nil
	case "signal":
		return map[string]any{"signal": step.Signal, "payload": in.Signals[step.Signal]}, nil
	case "workflow":
		child, err := s.Start(ctx, step.Workflow, 0, input, in.ID+"/"+step.Name)
		if err != nil {
			return nil, err
		}
		if child.Status != api.WorkflowCompleted {
			return nil, fmt.Errorf("child workflow %q ended %s: %s", step.Workflow, child.Status, child.Error)
		}
		return child.Output, nil
	default: // operation
		if s.reg == nil {
			return nil, fmt.Errorf("workflow: no operation registry wired for step %q", step.Name)
		}
		attempts := step.Retries + 1
		backoff := step.Backoff
		var lastErr error
		for attempt := 1; attempt <= attempts; attempt++ {
			s.mu.Lock()
			if inst, ok := s.instances[in.ID]; ok {
				inst.Steps[step.Name].Attempts = attempt
			}
			s.mu.Unlock()
			hctx := ctx
			var cancel context.CancelFunc
			if step.Timeout > 0 {
				hctx, cancel = context.WithTimeout(ctx, step.Timeout)
			}
			res, err := s.reg.Dispatch(hctx, api.OperationCall{
				Name: step.Operation, Input: input, Source: "workflow",
				IdempotencyKey: in.ID + "/" + step.Name})
			if cancel != nil {
				cancel()
			}
			if err == nil {
				return res.Output, nil
			}
			lastErr = err
			if attempt < attempts && backoff > 0 {
				s.sleep(backoff)
				backoff *= 2
			}
		}
		return nil, lastErr
	}
}

func (s *Service) compensate(ctx context.Context, instanceID string, def api.WorkflowDefinition, failedStep string) (*api.WorkflowInstance, error) {
	s.mu.Lock()
	in := s.instances[instanceID]
	completed := append([]string(nil), in.CompletedOrder...)
	byName := map[string]api.WorkflowStepDef{}
	for _, step := range def.Steps {
		byName[step.Name] = step
	}
	s.mu.Unlock()

	compensatedAny := false
	var compErrs []string
	for i := len(completed) - 1; i >= 0; i-- {
		step := byName[completed[i]]
		if step.Compensate == "" || s.reg == nil {
			continue
		}
		s.mu.Lock()
		input := s.stepInput(s.instances[instanceID], step)
		s.mu.Unlock()
		_, err := s.reg.Dispatch(ctx, api.OperationCall{Name: step.Compensate,
			Input: input, Source: "workflow",
			IdempotencyKey: instanceID + "/" + step.Name + "/compensate"})
		s.mu.Lock()
		st := s.instances[instanceID].Steps[step.Name]
		if err != nil {
			compErrs = append(compErrs, fmt.Sprintf("%s: %v", step.Name, err))
		} else {
			st.Status = "compensated"
			compensatedAny = true
		}
		s.persist(ctx, s.instances[instanceID])
		s.mu.Unlock()
	}
	s.mu.Lock()
	in = s.instances[instanceID]
	if len(compErrs) > 0 {
		in.Status = api.WorkflowFailed
		in.Error = fmt.Sprintf("step %q failed; compensation errors: %v", failedStep, compErrs)
	} else if compensatedAny {
		in.Status = api.WorkflowCompensated
	} else {
		in.Status = api.WorkflowFailed
	}
	s.persist(ctx, in)
	cp := cloneInstance(in)
	s.mu.Unlock()
	return cp, nil
}

var _ api.WorkflowService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "workflow"

type Plugin struct {
	svc *Service
	kv  api.KVService
	reg api.OperationRegistry
}

type PluginOption func(*Plugin)

func WithPluginKV(kv api.KVService) PluginOption { return func(p *Plugin) { p.kv = kv } }
func WithPluginRegistry(r api.OperationRegistry) PluginOption {
	return func(p *Plugin) { p.reg = r }
}
func New(opts ...PluginOption) *Plugin {
	p := &Plugin{}
	for _, o := range opts {
		o(p)
	}
	return p
}
func (p *Plugin) Name() string                   { return pluginName }
func (p *Plugin) Version() string                { return "2.1.0" }
func (p *Plugin) Dependencies() []string         { return []string{"operation"} }
func (p *Plugin) OptionalDependencies() []string { return []string{"kv"} }
func (p *Plugin) ConfigSchema() map[string]any   { return map[string]any{} }
func (p *Plugin) Capabilities() []string {
	return []string{"workflow.define", "workflow.start", "operation.dispatch"}
}
func (p *Plugin) Service() *Service {
	if p.svc == nil {
		p.svc = NewService(WithKV(p.kv), WithRegistry(p.reg))
	}
	return p.svc
}
func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	if p.kv == nil {
		if svc, ok := k.Registry().Lookup("kv"); ok {
			if kv, ok := svc.(api.KVService); ok {
				p.kv = kv
			}
		}
	}
	if p.reg == nil {
		svc, ok := k.Registry().Lookup("operation")
		if !ok {
			return fmt.Errorf("workflow: operation service not registered (enable operation plugin)")
		}
		reg, ok := svc.(api.OperationRegistry)
		if !ok {
			return fmt.Errorf("workflow: \"operation\" service has wrong type %T", svc)
		}
		p.reg = reg
	}
	svc := p.Service()
	if p.kv != nil && svc.kv == nil {
		svc.kv = p.kv
	}
	if svc.reg == nil {
		svc.reg = p.reg
	}
	if err := svc.Load(ctx); err != nil {
		return err
	}
	return k.Registry().Provide("workflow", api.WorkflowService(svc))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error  { return nil }
func (p *Plugin) Health() api.Health          { return api.Health{Status: "ok"} }

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
