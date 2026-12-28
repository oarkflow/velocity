// Package subprocess implements the out-of-process plugin runtime
// ("subprocess"): framed JSON RPC over stdin/stdout (4-byte big-endian
// length + JSON), versioned handshake, capability permissions checked
// at handshake (requested must be a subset of granted), explicit
// environment (host env never inherited), per-call timeout with
// process-group kill, and optional restart-on-crash.
//
// Protocol v1 frames:
//
//	host -> plugin: {"type":"hello","protocol":1,"capabilities":[...],"config":{...}}
//	plugin -> host: {"type":"hello_ack","protocol":1,"name":...,"version":...,
//	                 "operations":[...],"capabilities":[requested]}
//	host -> plugin: {"type":"call","id":...,"operation":...,"input":{...}}
//	plugin -> host: {"type":"result","id":...,"output":{...}} or {"error":...}
//	host -> plugin: {"type":"shutdown"}
package subprocess

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

const ProtocolVersion = 1
const maxFrameBytes = 16 << 20

type frame struct {
	Type         string         `json:"type"`
	ID           string         `json:"id,omitempty"`
	Protocol     int            `json:"protocol,omitempty"`
	Name         string         `json:"name,omitempty"`
	Version      string         `json:"version,omitempty"`
	Operation    string         `json:"operation,omitempty"`
	Operations   []string       `json:"operations,omitempty"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Config       map[string]any `json:"config,omitempty"`
	Input        map[string]any `json:"input,omitempty"`
	Output       map[string]any `json:"output,omitempty"`
	Error        string         `json:"error,omitempty"`
}

func writeFrame(w io.Writer, f frame) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readFrame(r io.Reader) (frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrameBytes {
		return frame{}, fmt.Errorf("%w: frame %d bytes exceeds limit", api.ErrSubprocessProtocol, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return frame{}, err
	}
	var f frame
	if err := json.Unmarshal(buf, &f); err != nil {
		return frame{}, fmt.Errorf("%w: %v", api.ErrSubprocessProtocol, err)
	}
	return f, nil
}

type process struct {
	spec  api.SubprocessSpec
	info  api.SubprocessInfo
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Reader
	mu    sync.Mutex // serializes calls (one in flight per plugin)
	seq   int
	dead  bool
}

type Service struct {
	mu             sync.Mutex
	procs          map[string]*process
	reg            api.OperationRegistry
	defaultTimeout time.Duration
}

type Option func(*Service)

func WithRegistry(r api.OperationRegistry) Option { return func(s *Service) { s.reg = r } }
func WithDefaultTimeout(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.defaultTimeout = d
		}
	}
}

func NewService(opts ...Option) *Service {
	s := &Service{procs: map[string]*process{}, defaultTimeout: 30 * time.Second}
	for _, o := range opts {
		o(s)
	}
	return s
}

func (s *Service) Start(ctx context.Context, spec api.SubprocessSpec) (*api.SubprocessInfo, error) {
	if spec.Name == "" || spec.Command == "" {
		return nil, fmt.Errorf("%w: spec needs name and command", api.ErrSubprocessProtocol)
	}
	// Resolved absolute path only — never PATH lookup / basename tricks.
	if !filepath.IsAbs(spec.Command) {
		return nil, fmt.Errorf("%w: command %q must be an absolute path", api.ErrSubprocessProtocol, spec.Command)
	}
	if st, err := os.Stat(spec.Command); err != nil || st.IsDir() {
		return nil, fmt.Errorf("%w: command %q not an executable file", api.ErrSubprocessProtocol, spec.Command)
	}
	s.mu.Lock()
	if _, dup := s.procs[spec.Name]; dup {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: plugin %q already running", api.ErrSubprocessProtocol, spec.Name)
	}
	s.mu.Unlock()

	p, err := s.spawn(ctx, spec)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.procs[spec.Name] = p
	s.mu.Unlock()

	// Register plugin operations into the operation registry when wired,
	// namespaced "<plugin>.<operation>".
	if s.reg != nil {
		for _, op := range p.info.Operations {
			opName := op
			_ = s.reg.Register(api.OperationDef{
				Name:        spec.Name + "." + opName,
				Description: "subprocess plugin " + spec.Name,
				Handler: func(ctx context.Context, call api.OperationCall) (map[string]any, error) {
					return s.Call(ctx, spec.Name, opName, call.Input)
				},
			})
		}
	}
	info := p.info
	return &info, nil
}

func (s *Service) spawn(ctx context.Context, spec api.SubprocessSpec) (*process, error) {
	cmd := exec.Command(spec.Command, spec.Args...)
	env := make([]string, 0, len(spec.Env))
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	cmd.Env = env // explicit only; never inherited
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	setProcessGroup(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = &limitedBuffer{max: 64 << 10}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("subprocess: start %q: %w", spec.Command, err)
	}
	p := &process{spec: spec, cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = s.defaultTimeout
	}
	type result struct {
		f   frame
		err error
	}
	ch := make(chan result, 1)
	go func() {
		if err := writeFrame(stdin, frame{Type: "hello", Protocol: ProtocolVersion,
			Capabilities: spec.Capabilities, Config: spec.Config}); err != nil {
			ch <- result{err: err}
			return
		}
		f, err := readFrame(p.out)
		ch <- result{f, err}
	}()
	select {
	case <-ctx.Done():
		p.kill()
		return nil, ctx.Err()
	case <-time.After(timeout):
		p.kill()
		return nil, fmt.Errorf("%w: handshake timeout for %q", api.ErrSubprocessProtocol, spec.Name)
	case r := <-ch:
		if r.err != nil {
			p.kill()
			return nil, fmt.Errorf("%w: handshake with %q: %v", api.ErrSubprocessProtocol, spec.Name, r.err)
		}
		ack := r.f
		if ack.Type != "hello_ack" || ack.Protocol != ProtocolVersion {
			p.kill()
			return nil, fmt.Errorf("%w: %q replied type=%q protocol=%d, want hello_ack/%d",
				api.ErrSubprocessProtocol, spec.Name, ack.Type, ack.Protocol, ProtocolVersion)
		}
		granted := map[string]bool{}
		for _, c := range spec.Capabilities {
			granted[c] = true
		}
		for _, want := range ack.Capabilities {
			if !granted[want] {
				p.kill()
				return nil, fmt.Errorf("%w: plugin %q requested %q, not granted",
					api.ErrSubprocessCapability, spec.Name, want)
			}
		}
		p.info = api.SubprocessInfo{Name: spec.Name, Version: ack.Version,
			Protocol: ack.Protocol, Operations: ack.Operations,
			Capabilities: ack.Capabilities, Running: true}
		return p, nil
	}
}

func (p *process) kill() {
	p.dead = true
	p.info.Running = false
	if p.cmd.Process != nil {
		killProcessGroup(p.cmd.Process.Pid)
		_ = p.cmd.Process.Kill()
	}
	_ = p.stdin.Close()
	go func() { _ = p.cmd.Wait() }()
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) < b.max {
		keep := b.max - len(b.buf)
		if keep > len(p) {
			keep = len(p)
		}
		b.buf = append(b.buf, p[:keep]...)
	}
	return len(p), nil
}
func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func (s *Service) Call(ctx context.Context, plugin, operation string, input map[string]any) (map[string]any, error) {
	s.mu.Lock()
	p, ok := s.procs[plugin]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: plugin %q not running", api.ErrSubprocessProtocol, plugin)
	}
	out, err := s.callOnce(ctx, p, operation, input)
	if err != nil && p.spec.RestartOnCrash && p.dead {
		np, serr := s.spawn(ctx, p.spec)
		if serr != nil {
			return nil, fmt.Errorf("subprocess: restart %q: %w", plugin, serr)
		}
		s.mu.Lock()
		s.procs[plugin] = np
		s.mu.Unlock()
		return s.callOnce(ctx, np, operation, input)
	}
	return out, err
}

func (s *Service) callOnce(ctx context.Context, p *process, operation string, input map[string]any) (map[string]any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dead {
		return nil, fmt.Errorf("%w: plugin %q process is dead", api.ErrSubprocessProtocol, p.spec.Name)
	}
	p.seq++
	id := fmt.Sprintf("%s-%d", p.spec.Name, p.seq)
	timeout := p.spec.Timeout
	if timeout <= 0 {
		timeout = s.defaultTimeout
	}
	type result struct {
		f   frame
		err error
	}
	ch := make(chan result, 1)
	go func() {
		if err := writeFrame(p.stdin, frame{Type: "call", ID: id, Operation: operation, Input: input}); err != nil {
			ch <- result{err: err}
			return
		}
		f, err := readFrame(p.out)
		ch <- result{f, err}
	}()
	select {
	case <-ctx.Done():
		p.kill()
		return nil, ctx.Err()
	case <-time.After(timeout):
		p.kill() // timeout = kill; a hung plugin cannot be trusted to resync framing
		return nil, fmt.Errorf("%w: call %q to %q timed out after %s (process killed)",
			api.ErrSubprocessProtocol, operation, p.spec.Name, timeout)
	case r := <-ch:
		if r.err != nil {
			p.kill()
			stderr := ""
			if lb, ok := p.cmd.Stderr.(*limitedBuffer); ok {
				stderr = strings.TrimSpace(lb.String())
			}
			return nil, fmt.Errorf("%w: call %q to %q: %v (stderr: %s)",
				api.ErrSubprocessProtocol, operation, p.spec.Name, r.err, stderr)
		}
		if r.f.ID != id {
			p.kill()
			return nil, fmt.Errorf("%w: response id %q != request %q", api.ErrSubprocessProtocol, r.f.ID, id)
		}
		if r.f.Error != "" {
			return nil, fmt.Errorf("subprocess plugin %q operation %q: %s", p.spec.Name, operation, r.f.Error)
		}
		if r.f.Output == nil {
			r.f.Output = map[string]any{}
		}
		return r.f.Output, nil
	}
}

func (s *Service) Stop(name string) error {
	s.mu.Lock()
	p, ok := s.procs[name]
	if ok {
		delete(s.procs, name)
	}
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: plugin %q not running", api.ErrSubprocessProtocol, name)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = writeFrame(p.stdin, frame{Type: "shutdown"})
	done := make(chan struct{})
	go func() { _ = p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		p.kill()
		<-done
	}
	p.dead = true
	p.info.Running = false
	return nil
}

func (s *Service) List() []*api.SubprocessInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*api.SubprocessInfo, 0, len(s.procs))
	for _, p := range s.procs {
		info := p.info
		info.Running = !p.dead
		out = append(out, &info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// StopAll stops every plugin (plugin Stop hook).
func (s *Service) StopAll() {
	for _, info := range s.List() {
		_ = s.Stop(info.Name)
	}
}

var _ api.SubprocessService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "subprocess"

type Plugin struct {
	svc *Service
	reg api.OperationRegistry
}

type PluginOption func(*Plugin)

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
func (p *Plugin) Dependencies() []string         { return nil }
func (p *Plugin) OptionalDependencies() []string { return []string{"operation"} }
func (p *Plugin) ConfigSchema() map[string]any {
	return map[string]any{"default_timeout_seconds": "int"}
}
func (p *Plugin) Capabilities() []string { return []string{"subprocess.run"} }
func (p *Plugin) Service() *Service {
	if p.svc == nil {
		p.svc = NewService(WithRegistry(p.reg))
	}
	return p.svc
}
func (p *Plugin) Init(_ context.Context, k api.Kernel) error {
	if p.reg == nil {
		if svc, ok := k.Registry().Lookup("operation"); ok {
			if reg, ok := svc.(api.OperationRegistry); ok {
				p.reg = reg
			}
		}
	}
	svc := p.Service()
	if p.reg != nil && svc.reg == nil {
		svc.reg = p.reg
	}
	return k.Registry().Provide("subprocess", api.SubprocessService(svc))
}
func (p *Plugin) Start(context.Context) error { return nil }
func (p *Plugin) Stop(context.Context) error {
	if p.svc != nil {
		p.svc.StopAll()
	}
	return nil
}
func (p *Plugin) Health() api.Health { return api.Health{Status: "ok"} }

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
