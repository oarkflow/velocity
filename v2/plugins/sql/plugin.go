// Package sql implements Velocity v2's SQL engine (v2.1.0): a
// SQLite-leaning relational layer over any api.KVService, parsed with
// github.com/oarkflow/sqlparser.
//
// Semantics highlights (see api/sql.go for the full contract):
//   - NULL three-valued logic everywhere, including JOIN ON and NOT IN
//   - statement atomicity (validate-then-apply; batch or undo restore)
//   - UNIQUE/CHECK/DEFAULT/FK/NOT NULL/type enforcement on every write
//   - exact int64, DECIMAL (math/big), TIMESTAMP, BLOB, JSON, UUID types
//   - declared indexes (CREATE INDEX / UNIQUE) + planner + EXPLAIN;
//     auto-index-every-column is opt-in compat (WithAutoIndexes), and
//     pre-2.1 tables migrate on first write/REINDEX
//   - no global parse lock: per-statement parser checkout, plan and
//     schema caches, prepared statements, streaming cursor
//   - registries for scalar/aggregate/table functions, collations,
//     virtual tables, index methods, hooks and authorizer
//   - unsupported constructs fail loudly, never silently
//
// Storage layout (per table):
//
//	sql/<table>/schema                  JSON Schema (columns, PK, indexes, FKs, stats)
//	sql/<table>/row/<pk>                JSON row
//	sql/<table>/seq                     auto-increment counter
//	sql/<table>/idx/<index>/<tuple>/<pk>        equality index entries
//	sql/<table>/rangeidx/<index>/<enc>/<pk>     range index entries
package sql

import (
	"context"
	"fmt"

	"github.com/oarkflow/velocity/v2/api"
)

// Plugin wires an Engine into the kernel. Construct with NewPlugin and
// register it with cmd/velocityd's plugin list.
type Plugin struct {
	kvDep string
	eng   *Engine
	opts  []Option
}

// NewPlugin returns a sql Plugin depending on the KVService plugin named
// kvDep (defaults to "kv" for boot ordering; the service is always looked
// up under the fixed registry name "kv" regardless of which concrete
// plugin provided it).
func NewPlugin(kvDep string, opts ...Option) *Plugin {
	if kvDep == "" {
		kvDep = "kv"
	}
	return &Plugin{kvDep: kvDep, opts: opts}
}

// Engine returns the plugin's engine after Init (nil before), so hosts
// can register functions/virtual tables/hooks.
func (p *Plugin) Engine() *Engine { return p.eng }

func (p *Plugin) Name() string    { return "sql" }
func (p *Plugin) Version() string { return "2.1.0" }

func (p *Plugin) Dependencies() []string { return []string{p.kvDep} }

// OptionalDependencies lists "tracing" so, when a tracing plugin is
// enabled, it Inits before this plugin — making the optional
// Registry.Lookup("tracing") below deterministic rather than a boot-order
// race, matching the pattern established by plugins/web.
func (p *Plugin) OptionalDependencies() []string { return []string{"tracing"} }

func (p *Plugin) Init(_ context.Context, k api.Kernel) error {
	svc := k.Registry().MustLookup("kv")
	kv, ok := svc.(api.KVService)
	if !ok {
		return fmt.Errorf("sql: service %q registered under name %q is not an api.KVService (got %T)", p.kvDep, "kv", svc)
	}
	p.eng = NewEngine(kv, p.opts...)

	if tSvc, ok := k.Registry().Lookup("tracing"); ok {
		if tr, ok := tSvc.(api.TracingService); ok {
			p.eng.SetTracer(tr)
		}
	}

	return k.Registry().Provide("sql", p.eng)
}

func (p *Plugin) Start(_ context.Context) error { return nil }
func (p *Plugin) Stop(_ context.Context) error  { return nil }

func (p *Plugin) Health() api.Health {
	if p.eng == nil {
		return api.Health{Status: "down", Detail: "not initialized"}
	}
	return api.Health{Status: "ok"}
}

var (
	_ api.Plugin                         = (*Plugin)(nil)
	_ api.PluginWithOptionalDependencies = (*Plugin)(nil)
)
