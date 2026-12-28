# Velocity Operations Platform (Phase D) + Ecosystem (Phase E)

One typed **Operation registry** every surface dispatches through, a
**BCL workflow engine** with saga compensation, **scheduler**, durable
**queue**, **pub/sub + CDC** log, signed **webhooks**, a **subprocess
plugin runtime**, a sandboxed-activity plugin, and a **conformance
kit**. All new code; storage is `api.KVService` under `ops/`, `wf/`,
`queue/`, `sched/`, `pubsub/`, `webhook/` prefixes with in-memory
fallback (`operation.NewMemKV()`) for tests/examples.

## Plugins and services

| Plugin (`Name()`) | Constructor | Service name | Hard deps | Optional deps |
|---|---|---|---|---|
| `operation` | `operation.New()` | `operation` (`api.OperationRegistry`) | — | `kv` |
| `workflow` | `workflow.New()` | `workflow` (`api.WorkflowService`) | `operation` | `kv` |
| `queue` | `queue.New()` | `queue` (`api.QueueService`) | — | `kv` |
| `scheduler` | `scheduler.New()` | `scheduler` (`api.SchedulerService`) | — | `kv`, `operation` |
| `pubsub` | `pubsub.New()` | `pubsub-log` (`api.PubSubLogService`) | — | `kv` |
| `webhook` | `webhook.New()` | `webhook` (`api.WebhookService`) | — | `kv`, `operation` |
| `subprocess` | `subprocess.New()` | `subprocess` (`api.SubprocessService`) | — | `operation` |
| `wasmactivity` | `wasmactivity.New()` | `wasmactivity` (`api.WasmActivityService`) | — | `operation` |

Note: `pubsub-log`, not `pubsub` — the Redis-style fire-and-forget
`api.PubSubService` already owns `pubsub`; the durable revision log is
`api.PubSubLogService`. Every constructor takes optional config
functions (`WithPluginKV`, `WithPluginRegistry`, …) and every service
constructor takes its own (`WithKV`, `WithClock`, `WithMaxAttempts`,
…). Manifest config keys are declared by each plugin's
`ConfigSchema()`.

Bootstrap wiring the integrator must add (imports + plugin list +
manifest entries):

```go
opoperation "github.com/oarkflow/velocity/v2/plugins/operation"
opworkflow  "github.com/oarkflow/velocity/v2/plugins/workflow"
opqueue     "github.com/oarkflow/velocity/v2/plugins/queue"
opscheduler "github.com/oarkflow/velocity/v2/plugins/scheduler"
oppubsub    "github.com/oarkflow/velocity/v2/plugins/pubsub"
opwebhook   "github.com/oarkflow/velocity/v2/plugins/webhook"
opsubproc   "github.com/oarkflow/velocity/v2/plugins/subprocess"
opwasm      "github.com/oarkflow/velocity/v2/plugins/wasmactivity"

// in AllPlugins() / manifest-enabled set, after kv:
opoperation.New(), opworkflow.New(), opqueue.New(), opscheduler.New(),
oppubsub.New(), opwebhook.New(), opsubproc.New(), opwasm.New(),
```

Manifest (BCL) entries: `plugin "operation" { enabled true config {} }`
etc. for `workflow`, `queue`, `scheduler`, `pubsub`, `webhook`,
`subprocess`, `wasmactivity`.

## Operation registry

`api.OperationDef`: name, input/output schema (JSON-schema-lite field
specs, `Strict` rejects undeclared fields), timeout, retry policy
(exponential backoff), required capabilities, idempotency field.
Dispatch validates schema + capabilities, deduplicates by idempotency
key (persisted under `ops/idem/`), retries, and runs the interceptor
chain. Interceptors can **veto**: `AuthInterceptor`,
`QuotaInterceptor`, `RateLimitInterceptor`, `AuditInterceptor`,
`TracingInterceptor` (hook-based; wire OTel at the composition root).

Adapters (in `plugins/operation`): `HTTPHandler` (POST `/<op>`, JSON
body, `X-Tenant`/`X-Actor`/`Idempotency-Key`/`X-Capabilities` headers),
`RunCLI`, `CronAdapter`, `QueueAdapter`, `WorkflowAdapter`,
`WebhookAdapter`, `SQLTableFunctionAdapter` (operation as SQL
table-function shape; register with `api.SQLRegistry.RegisterTableFunc`
— see the e2e example).

## Workflow engine (BCL)

Parsed with the real `github.com/oarkflow/bcl` (`CompileBytes`,
`Strict`). Unknown keys/kinds, missing operations, unknown
dependencies and cycles are loud errors.

```bcl
workflow "order" {
  version 1
  step "reserve" {
    operation "inventory.reserve"
    compensate "inventory.release"
    retries 2
    backoff_ms 100
    timeout_ms 5000
    depends_on []
    input { qty 1 }
  }
  step "wait"    { kind "timer"    wait_ms 50       depends_on ["reserve"] }
  step "approve" { kind "approval"                  depends_on ["wait"] }
  step "paid"    { kind "signal"   signal "payment" depends_on ["approve"] }
  step "child"   { kind "workflow" workflow "ship"  depends_on ["paid"] }
}
```

Step input = workflow input merged with step `input`, plus `_steps`
(prior outputs), `_workflow`, `_instance`. Execution is synchronous
and deterministic (topological order, definition order breaks ties)
until completion, failure, or a waiting approval/signal step;
`Approve`/`Signal`/`Resume` advance it. On failure, completed steps'
`compensate` operations run in **reverse completion order** (saga);
status ends `compensated` (or `failed` if compensation itself fails).
Definitions are versioned (`wf/def/<name>/<version>`; instances pin
their version), starts are idempotent by key, every transition is
persisted to KV (`wf/instance/<id>`) before the next step runs, and
operation idempotency keys are `<instance>/<step>`, so resume after a
crash does not re-run completed steps. Parallel branches execute
sequentially in topo order (determinism over parallelism — a stated
limit, not a silent one).

## Scheduler

Cron (own 5-field parser: `*`, `*/n`, `a-b`, `a-b/n`, lists; names
like `MON` error loudly; dom/dow OR semantics), one-shot, interval.
Jobs persist under `sched/job/`. Firing requires a **fencing lease**
(`AcquireLease` issues strictly increasing tokens, persisted at
`sched/lease`); `Tick` with a stale/expired token is refused
(`api.ErrSchedulerFenced`), so a partitioned old leader cannot fire.
`Run` is the leader loop; the plugin starts it on `Start`.

## Queue

Durable messages (`queue/msg/`), visibility-timeout leases with
lease tokens (stale-token Ack/Nack refused), priorities, per-tenant
round-robin fairness, max-attempts → dead-letter queue, delayed
visibility, idempotent enqueue. `RunWorker` dequeues → handler →
Ack/Nack.

## Pub/sub + CDC

Revision-ordered append log per tenant topic (`pubsub/log/…`),
consumer offsets (`pubsub/offset/…`, regression refused), `Poll`
without advancing, `Commit` to advance, `Replay` from any revision.
`PublishCDC` validates op ∈ insert/update/delete and publishes to
`cdc.<entity>`. Tenant topics are isolated (`<tenant>/<topic>`).

## Webhooks

Outbound: HMAC-SHA256 signature header
`X-Velocity-Signature: t=<unix>,v1=<hex>` over `t.body`, retries with
backoff, delivery log (`webhook/delivery/`), subscriptions persisted
(`webhook/sub/`). **SSRF guard**: http/https only; private, loopback,
link-local and multicast targets are refused at subscribe time (IP
literals) and at dial time against the resolved IP, dialing the
validated address directly (DNS-rebinding safe); redirects re-validated.
`AllowPrivate: true` on a subscription is the explicit opt-out (tests,
on-prem). Inbound: `VerifyInbound` checks HMAC (constant-time) and a
timestamp replay window; `InboundHandler` additionally deduplicates
by `X-Velocity-Delivery` id and can dispatch an operation.

## Subprocess plugin runtime

Framed JSON RPC over stdin/stdout: 4-byte big-endian length + JSON.
Versioned handshake (`hello`/`hello_ack`, protocol 1), capability
permissions (plugin-requested ⊆ host-granted, else the process is
killed and `api.ErrSubprocessCapability` returned), explicit
environment only (host env never inherited), absolute command path
only (no PATH/basename lookup), per-call timeout with process-group
kill (a hung plugin cannot resync framing), optional restart-on-crash.
Plugin operations register into the operation registry as
`<plugin>.<operation>` when a registry is wired. One call in flight
per plugin (serialized). Example external program:
`examples/subprocess_plugin` (stdlib only).

## WASM activity — honest limit

**There is no WASM runtime dependency in this build** (checked
`go.mod`/`go.sum`: no wazero/wasmtime/wasmer), and adding one is a
`go.mod` decision for the integrator. A real `.wasm` module is
validated (magic + version) and then **refused** with
`api.ErrWasmRuntimeUnavailable` — execution is never faked. The
supported path is sandbox-exec: `FallbackCommand` runs as a
capability-limited subprocess (allowlist of resolved paths, explicit
env, timeout + process-group kill, bounded output) exchanging one
JSON object on stdin/stdout; results report `Mode: "sandbox-exec"`.
When a runtime dep lands, real module execution slots behind the same
`api.WasmActivityService` interface.

## Conformance kit

```go
func TestConformance(t *testing.T) {
    conformance.RunPluginTests(t, func() api.Plugin { return myplugin.New() },
        conformance.WithService("kv", fakeKV)) // dependency fakes
}
```

Checks identity, `ConfigSchema()` declaration + schema types,
`Capabilities()` declaration, and lifecycle (Init → Start → Health →
Stop, Stop idempotent and time-bounded) against a fake kernel. All
eight operations plugins and the subprocess example pass it
(`conformance/conformance_test.go`).

## Example

`go run ./examples/operations_e2e` — BCL workflow → queue →
subprocess activity → SQL-virtual-table-shaped query over search-shaped KV data
(`registerDocsSQL` wires the vtab + `search_docs` table function onto
`api.SQLRegistry` for the integrator) →
signed webhook, plus a failing workflow proving reverse-order saga
compensation. `go test ./examples/operations_e2e/` asserts it.

## Known limits

- Workflow branches run sequentially (deterministic topo order).
- Queue/pubsub/workflow/scheduler state is authoritative in memory
  with KV write-through + reload on Init; multi-process writers need
  the scheduler-style fencing lease pattern extended per service.
- Subprocess calls serialize per plugin process; scale by starting
  multiple named instances.
- No WASM execution (above). No child-workflow waiting across process
  restarts beyond instance persistence + `Resume`.
