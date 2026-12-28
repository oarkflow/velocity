package main

// Plugin registration for the velocityd binary.
//
// Built-in plugins register themselves with the kernel descriptor
// registry when internal/bootstrap is imported. Third-party /
// additional plugins self-register the same way from their own
// package init() (kernel.RegisterDescriptor with a Factory); wiring
// one into velocityd is exactly one blank-import line below — no
// central list, no bootstrap edit.
//
// Integrator: for each new plugin package (operation, workflow,
// queue, scheduler, pubsub, webhook, subprocess, wasmactivity, ...)
// that self-registers in init(), add one line here AND the identical
// line in cmd/velocity/plugins.go, e.g.:
//
//	_ "github.com/oarkflow/velocity/v2/plugins/operation"
//
// If a plugin does NOT self-register, add its descriptor to
// internal/bootstrap/descriptors.go instead (one entry), or call
// bootstrap.RegisterDescriptor(...) from an init() in this package.
import _ "github.com/oarkflow/velocity/v2/internal/bootstrap"
