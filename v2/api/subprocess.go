package api

import (
	"context"
	"errors"
	"time"
)

var (
	ErrSubprocessProtocol     = errors.New("subprocess: protocol error")
	ErrSubprocessCapability   = errors.New("subprocess: capability not granted")
	ErrWasmRuntimeUnavailable = errors.New("wasmactivity: no WASM runtime dependency available; refusing to fake execution")
)

// Capability names a subprocess/WASM activity may request. The host
// grants a subset; requesting more than granted fails the handshake.
const (
	CapabilityOperationDispatch = "operation.dispatch"
	CapabilityKVRead            = "kv.read"
	CapabilityKVWrite           = "kv.write"
	CapabilityNetwork           = "network"
	CapabilityFilesystem        = "filesystem"
)

// SubprocessSpec describes one external plugin program.
type SubprocessSpec struct {
	Name string
	// Command is an explicit executable path (resolved, never a shell).
	Command string
	Args    []string
	// Env is the COMPLETE environment; host env is never inherited.
	Env     map[string]string
	WorkDir string
	// Capabilities granted to this plugin.
	Capabilities []string
	// Config is handed to the plugin in the handshake.
	Config  map[string]any
	Timeout time.Duration // per call; zero = service default
	// RestartOnCrash restarts the process once per failed call.
	RestartOnCrash bool
}

// SubprocessInfo describes a running subprocess plugin.
type SubprocessInfo struct {
	Name         string
	Version      string
	Protocol     int
	Operations   []string
	Capabilities []string
	Running      bool
}

// SubprocessService is provided by plugins/subprocess as "subprocess".
type SubprocessService interface {
	Start(ctx context.Context, spec SubprocessSpec) (*SubprocessInfo, error)
	Call(ctx context.Context, plugin, operation string, input map[string]any) (map[string]any, error)
	Stop(name string) error
	List() []*SubprocessInfo
}

// WasmActivitySpec describes one sandboxed activity. Exactly one of
// ModulePath (real .wasm — requires a runtime dependency this build
// does not have, so it errors loudly) or FallbackCommand (sandbox-exec
// via the subprocess runtime) must be set.
type WasmActivitySpec struct {
	Name            string
	ModulePath      string
	FallbackCommand string
	FallbackArgs    []string
	Env             map[string]string
	Capabilities    []string
	Timeout         time.Duration
	MaxOutputBytes  int
}

// WasmActivityResult reports what actually ran — never claims WASM
// execution when the sandbox-exec fallback ran instead.
type WasmActivityResult struct {
	Output   map[string]any
	Mode     string // "sandbox-exec" (only mode in this build)
	ExitCode int
}

// WasmActivityService is provided by plugins/wasmactivity as
// "wasmactivity".
type WasmActivityService interface {
	RunActivity(ctx context.Context, spec WasmActivitySpec, input map[string]any) (*WasmActivityResult, error)
}
