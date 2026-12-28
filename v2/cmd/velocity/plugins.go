package main

// Plugin registration for the velocity CLI binary: identical wiring
// to cmd/velocityd/plugins.go. Built-ins register via
// internal/bootstrap; each additional self-registering plugin
// (operation, workflow, queue, scheduler, pubsub, webhook,
// subprocess, wasmactivity, ...) needs exactly one blank-import line
// here and the identical line in cmd/velocityd/plugins.go, e.g.:
//
//	_ "github.com/oarkflow/velocity/v2/plugins/operation"
import _ "github.com/oarkflow/velocity/v2/internal/bootstrap"
