// Package wasmactivity implements the sandboxed-activity plugin
// ("wasmactivity").
//
// HONEST LIMIT: this build has NO WASM runtime dependency (checked
// go.mod/go.sum: no wazero/wasmtime/wasmer), and adding one is the
// integrator's go.mod decision. So a real .wasm module is validated
// (magic + version header) and then REFUSED with
// api.ErrWasmRuntimeUnavailable — execution is never faked. The
// supported path is sandbox-exec: FallbackCommand runs as a
// capability-limited subprocess (explicit env, timeout + process-group
// kill, bounded output, resolved absolute path) exchanging one JSON
// object on stdin/stdout, and the result Mode says "sandbox-exec".
// When a WASM runtime dep lands, RunActivity gains a real module path
// behind this same interface.
package wasmactivity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

type Service struct {
	defaultTimeout   time.Duration
	defaultMaxOutput int
	allowedCommands  map[string]bool // resolved absolute paths; empty = any absolute path
}

type Option func(*Service)

func WithDefaultTimeout(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.defaultTimeout = d
		}
	}
}
func WithDefaultMaxOutput(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.defaultMaxOutput = n
		}
	}
}

// WithAllowedCommands restricts FallbackCommand to these resolved paths.
func WithAllowedCommands(paths []string) Option {
	return func(s *Service) {
		s.allowedCommands = map[string]bool{}
		for _, p := range paths {
			if abs, err := filepath.EvalSymlinks(p); err == nil {
				p = abs
			}
			s.allowedCommands[p] = true
		}
	}
}

func NewService(opts ...Option) *Service {
	s := &Service{defaultTimeout: 30 * time.Second, defaultMaxOutput: 1 << 20}
	for _, o := range opts {
		o(s)
	}
	return s
}

// ValidateModule checks the WASM magic + version header.
func ValidateModule(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(raw) < 8 || !bytes.Equal(raw[:4], []byte{0x00, 'a', 's', 'm'}) {
		return fmt.Errorf("wasmactivity: %q is not a WASM module (bad magic)", path)
	}
	if !bytes.Equal(raw[4:8], []byte{0x01, 0x00, 0x00, 0x00}) {
		return fmt.Errorf("wasmactivity: %q has unsupported WASM version %v", path, raw[4:8])
	}
	return nil
}

func (s *Service) RunActivity(ctx context.Context, spec api.WasmActivitySpec, input map[string]any) (*api.WasmActivityResult, error) {
	if spec.ModulePath != "" && spec.FallbackCommand != "" {
		return nil, fmt.Errorf("wasmactivity: set exactly one of ModulePath / FallbackCommand")
	}
	if spec.ModulePath != "" {
		if err := ValidateModule(spec.ModulePath); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: module %q is valid WASM but cannot execute in this build; "+
			"use FallbackCommand (sandbox-exec) or add a WASM runtime dependency",
			api.ErrWasmRuntimeUnavailable, spec.ModulePath)
	}
	if spec.FallbackCommand == "" {
		return nil, fmt.Errorf("wasmactivity: spec needs ModulePath or FallbackCommand")
	}
	if !filepath.IsAbs(spec.FallbackCommand) {
		return nil, fmt.Errorf("wasmactivity: fallback command %q must be an absolute path", spec.FallbackCommand)
	}
	resolved := spec.FallbackCommand
	if abs, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = abs
	}
	if len(s.allowedCommands) > 0 && !s.allowedCommands[resolved] {
		return nil, fmt.Errorf("%w: command %q not in allowlist", api.ErrSubprocessCapability, resolved)
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = s.defaultTimeout
	}
	maxOut := spec.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = s.defaultMaxOutput
	}

	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(hctx, resolved, spec.FallbackArgs...)
	env := make([]string, 0, len(spec.Env))
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	cmd.Env = env // explicit only
	setProcessGroup(cmd)
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			killProcessGroup(cmd.Process.Pid)
		}
		return cmd.Process.Kill()
	}
	inRaw, _ := json.Marshal(input)
	cmd.Stdin = bytes.NewReader(inRaw)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = maxOut, 64<<10
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exit := 0
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	if hctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("wasmactivity: activity %q timed out after %s (killed)", spec.Name, timeout)
	}
	if err != nil {
		return &api.WasmActivityResult{Mode: "sandbox-exec", ExitCode: exit},
			fmt.Errorf("wasmactivity: activity %q failed: %v (stderr: %s)", spec.Name, err, stderr.String())
	}
	if stdout.truncated {
		return nil, fmt.Errorf("wasmactivity: activity %q output exceeded %d bytes", spec.Name, maxOut)
	}
	var output map[string]any
	if len(bytes.TrimSpace(stdout.buf)) > 0 {
		if jerr := json.Unmarshal(stdout.buf, &output); jerr != nil {
			return nil, fmt.Errorf("wasmactivity: activity %q stdout is not a JSON object: %v", spec.Name, jerr)
		}
	}
	if output == nil {
		output = map[string]any{}
	}
	return &api.WasmActivityResult{Output: output, Mode: "sandbox-exec", ExitCode: exit}, nil
}

type limitedBuffer struct {
	buf       []byte
	max       int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(b.buf)+len(p) > b.max {
		keep := b.max - len(b.buf)
		if keep > 0 {
			b.buf = append(b.buf, p[:keep]...)
		}
		b.truncated = true
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}
func (b *limitedBuffer) String() string { return string(b.buf) }

var _ api.WasmActivityService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "wasmactivity"

type Plugin struct{ svc *Service }

type PluginOption func(*Plugin)

func New(opts ...PluginOption) *Plugin {
	p := &Plugin{}
	for _, o := range opts {
		o(p)
	}
	return p
}
func (p *Plugin) Name() string                   { return pluginName }
func (p *Plugin) Version() string                { return "2.1.0" }
func (p *Plugin) Dependencies() []string         { return nil }
func (p *Plugin) OptionalDependencies() []string { return []string{"operation"} }
func (p *Plugin) ConfigSchema() map[string]any {
	return map[string]any{"default_timeout_seconds": "int", "allowed_commands": "[]string"}
}
func (p *Plugin) Capabilities() []string { return []string{"activity.sandbox-exec"} }
func (p *Plugin) Service() *Service {
	if p.svc == nil {
		p.svc = NewService()
	}
	return p.svc
}
func (p *Plugin) Init(_ context.Context, k api.Kernel) error {
	return k.Registry().Provide("wasmactivity", api.WasmActivityService(p.Service()))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error  { return nil }
func (p *Plugin) Health() api.Health {
	return api.Health{Status: "ok", Detail: "sandbox-exec only; no WASM runtime dep in this build"}
}

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
