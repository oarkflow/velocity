package workflow

import (
	"fmt"
	"time"

	"github.com/oarkflow/bcl"
	"github.com/oarkflow/velocity/v2/api"
)

// BCL workflow format (parsed with the real github.com/oarkflow/bcl):
//
//	workflow "order" {
//	  version 1
//	  step "reserve" {
//	    operation "inventory.reserve"
//	    compensate "inventory.release"
//	    retries 2
//	    backoff_ms 100
//	    timeout_ms 5000
//	    depends_on []
//	    input { qty 1 }
//	  }
//	  step "wait"    { kind "timer"    wait_ms 50        depends_on ["reserve"] }
//	  step "approve" { kind "approval"                   depends_on ["wait"] }
//	  step "paid"    { kind "signal"   signal "payment"  depends_on ["approve"] }
//	  step "child"   { kind "workflow" workflow "ship"   depends_on ["paid"] }
//	}
//
// Unknown keys, missing operations, unknown dependencies and cycles are
// loud errors — never silently ignored.
func ParseBCL(src []byte) (api.WorkflowDefinition, error) {
	n, err := bcl.CompileBytes(src, &bcl.Options{Strict: true})
	if err != nil {
		return api.WorkflowDefinition{}, fmt.Errorf("%w: %v", api.ErrWorkflowInvalid, err)
	}
	var wfBlock map[string]any
	for _, b := range n.Blocks {
		if b["type"] == "workflow" {
			if wfBlock != nil {
				return api.WorkflowDefinition{}, fmt.Errorf("%w: exactly one workflow block per document", api.ErrWorkflowInvalid)
			}
			wfBlock = b
		} else {
			return api.WorkflowDefinition{}, fmt.Errorf("%w: unknown top-level block %q", api.ErrWorkflowInvalid, b["type"])
		}
	}
	if wfBlock == nil {
		return api.WorkflowDefinition{}, fmt.Errorf("%w: no workflow block", api.ErrWorkflowInvalid)
	}
	def := api.WorkflowDefinition{Name: str(wfBlock["id"]), Version: 1}
	body, _ := wfBlock["body"].(map[string]any)
	for key, val := range body {
		switch key {
		case "version":
			def.Version = intVal(val)
		case "step":
			steps, ok := val.([]any)
			if !ok {
				return def, fmt.Errorf("%w: step must be repeated blocks", api.ErrWorkflowInvalid)
			}
			for _, raw := range steps {
				step, err := parseStep(raw)
				if err != nil {
					return def, err
				}
				def.Steps = append(def.Steps, step)
			}
		default:
			return def, fmt.Errorf("%w: unknown workflow key %q", api.ErrWorkflowInvalid, key)
		}
	}
	if err := ValidateDefinition(def); err != nil {
		return def, err
	}
	return def, nil
}

func parseStep(raw any) (api.WorkflowStepDef, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return api.WorkflowStepDef{}, fmt.Errorf("%w: malformed step block", api.ErrWorkflowInvalid)
	}
	step := api.WorkflowStepDef{Name: str(m["id"]), Kind: "operation"}
	body, _ := m["body"].(map[string]any)
	for key, val := range body {
		switch key {
		case "kind":
			step.Kind = str(val)
		case "operation":
			step.Operation = str(val)
		case "compensate":
			step.Compensate = str(val)
		case "workflow":
			step.Workflow = str(val)
		case "signal":
			step.Signal = str(val)
		case "retries":
			step.Retries = intVal(val)
		case "backoff_ms":
			step.Backoff = time.Duration(intVal(val)) * time.Millisecond
		case "timeout_ms":
			step.Timeout = time.Duration(intVal(val)) * time.Millisecond
		case "wait_ms":
			step.Wait = time.Duration(intVal(val)) * time.Millisecond
		case "depends_on":
			list, ok := val.([]any)
			if !ok {
				return step, fmt.Errorf("%w: step %q depends_on must be a list", api.ErrWorkflowInvalid, step.Name)
			}
			for _, d := range list {
				step.DependsOn = append(step.DependsOn, str(d))
			}
		case "input":
			in, ok := val.(map[string]any)
			if !ok {
				return step, fmt.Errorf("%w: step %q input must be a block", api.ErrWorkflowInvalid, step.Name)
			}
			step.Input = in
		default:
			return step, fmt.Errorf("%w: step %q unknown key %q", api.ErrWorkflowInvalid, step.Name, key)
		}
	}
	return step, nil
}

func str(v any) string { s, _ := v.(string); return s }

func intVal(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}

// ValidateDefinition checks names, kinds, dependencies and acyclicity.
func ValidateDefinition(def api.WorkflowDefinition) error {
	if def.Name == "" {
		return fmt.Errorf("%w: workflow name required", api.ErrWorkflowInvalid)
	}
	if def.Version < 1 {
		return fmt.Errorf("%w: workflow %q version must be >= 1", api.ErrWorkflowInvalid, def.Name)
	}
	if len(def.Steps) == 0 {
		return fmt.Errorf("%w: workflow %q has no steps", api.ErrWorkflowInvalid, def.Name)
	}
	byName := map[string]api.WorkflowStepDef{}
	for _, s := range def.Steps {
		if s.Name == "" {
			return fmt.Errorf("%w: step name required", api.ErrWorkflowInvalid)
		}
		if _, dup := byName[s.Name]; dup {
			return fmt.Errorf("%w: duplicate step %q", api.ErrWorkflowInvalid, s.Name)
		}
		switch s.Kind {
		case "", "operation":
			if s.Operation == "" {
				return fmt.Errorf("%w: step %q needs operation", api.ErrWorkflowInvalid, s.Name)
			}
		case "timer":
			if s.Wait < 0 {
				return fmt.Errorf("%w: step %q wait_ms negative", api.ErrWorkflowInvalid, s.Name)
			}
		case "approval":
		case "signal":
			if s.Signal == "" {
				return fmt.Errorf("%w: step %q needs signal name", api.ErrWorkflowInvalid, s.Name)
			}
		case "workflow":
			if s.Workflow == "" {
				return fmt.Errorf("%w: step %q needs workflow name", api.ErrWorkflowInvalid, s.Name)
			}
		default:
			return fmt.Errorf("%w: step %q unknown kind %q", api.ErrWorkflowInvalid, s.Name, s.Kind)
		}
		byName[s.Name] = s
	}
	for _, s := range def.Steps {
		for _, dep := range s.DependsOn {
			if _, ok := byName[dep]; !ok {
				return fmt.Errorf("%w: step %q depends on unknown %q", api.ErrWorkflowInvalid, s.Name, dep)
			}
		}
	}
	if _, err := topoOrder(def); err != nil {
		return err
	}
	return nil
}

// topoOrder returns steps in dependency order (definition order breaks
// ties, so execution and compensation order are deterministic).
func topoOrder(def api.WorkflowDefinition) ([]api.WorkflowStepDef, error) {
	done := map[string]bool{}
	var out []api.WorkflowStepDef
	for len(out) < len(def.Steps) {
		progressed := false
		for _, s := range def.Steps {
			if done[s.Name] {
				continue
			}
			ready := true
			for _, dep := range s.DependsOn {
				if !done[dep] {
					ready = false
				}
			}
			if ready {
				out = append(out, s)
				done[s.Name] = true
				progressed = true
			}
		}
		if !progressed {
			return nil, fmt.Errorf("%w: workflow %q has a dependency cycle", api.ErrWorkflowInvalid, def.Name)
		}
	}
	return out, nil
}
