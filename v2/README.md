# Velocity v2.1.0

Velocity v2 is a microkernel/plugin rework of the original Velocity data engine. Instead of one monolithic `DB` type, v2 is a small dependency-free kernel (plugin lifecycle, descriptor registry, typed service registry, event bus, strict scoped config) plus 42 registered plugins (44 plugin directories; `s3auth` and `preview` are libraries) — key-value, object storage (S3-compatible), SQL, secrets, encryption, multiple auth providers, compliance/audit, backup/restore, erasure coding, replication, Raft, search + knowledge graph, a Redis-compatible server, and (new in v2.1) a typed operation registry, BCL workflow/activity engine, scheduler, durable queue, pub/sub + CDC, signed webhooks, and a subprocess plugin runtime — all swappable via a BCL manifest with zero code changes. Third-party plugins self-register with a descriptor + blank import; no fork required.

**v2.1.0 (2026-12-28)** is a correctness/security/extensibility release driven by a full audit: silently-wrong SQL constructs now execute or error loudly, the default daemon binds loopback with no known secret, WAL/batch durability holes are closed, kernel reload is atomic with factory-owned instances, and lightweight build profiles ship (see [`docs/BUILD_PROFILES.md`](docs/BUILD_PROFILES.md) and [`docs/OPERATIONS.md`](docs/OPERATIONS.md)). Breaking changes are listed under [Known limitations](#known-limitations). Where something is a known limitation, it's stated as one, not hidden.

> **v1** (the original monolithic engine) lives untouched at the repository root. v2 is a separate Go module (`github.com/oarkflow/velocity/v2`) and does not replace it — see [Relationship to v1](#relationship-to-v1).

---

## Table of contents

- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Plugin catalog](#plugin-catalog)
  - [Storage engines](#storage-engines)
  - [Key-Value](#key-value)
  - [Object storage (S3-compatible)](#object-storage-s3-compatible)
  - [Secrets & Encryption](#secrets--encryption)
  - [Authentication & Authorization](#authentication--authorization)
  - [Compliance, Audit & IAM](#compliance-audit--iam)
  - [Reliability: Backup, Envelope, Erasure, Replication](#reliability-backup-envelope-erasure-replication)
  - [SQL](#sql)
  - [Search & Knowledge Graph](#search--knowledge-graph)
  - [Redis-compatible layer](#redis-compatible-layer)
  - [HTTP / S3 API server](#http--s3-api-server-web)
  - [JSON documents & dot-notation access](#json-documents--dot-notation-access)
  - [Config import/export (.env, JSON)](#config-importexport-env-json)
  - [Secure sandboxed command execution](#secure-sandboxed-command-execution)
  - [Utilities: Lock, Extractor, Notifications, Metrics](#utilities-lock-extractor-notifications-metrics)
  - [Operations platform (v2.1)](#operations-platform-v21)
- [CLI reference](#cli-reference)
- [Server daemon & manifest reference](#server-daemon--manifest-reference)
- [Examples](#examples)
- [Benchmarks](#benchmarks)
- [Testing & production readiness](#testing--production-readiness)
- [Known limitations](#known-limitations)
- [Relationship to v1](#relationship-to-v1)

---

## Quick start

```bash
go build ./...
go vet ./...
go test ./...
```

### Run the server daemon

```bash
go run ./cmd/velocityd -manifest config/velocityd.example.bcl
```

This boots every plugin enabled in the manifest (27 by default) and starts the HTTP/S3 API on `127.0.0.1:8090` and a real Redis-compatible RESP server on `127.0.0.1:6380`. Loopback is the default everywhere; a non-loopback bind without authentication is refused at startup.

The example manifest leaves RESP unauthenticated **on loopback only**, so it works immediately. Set `password` in the `resp` block before any non-loopback bind — unauthenticated non-loopback is refused:

```bash
redis-cli -p 6380 SET foo bar
redis-cli -p 6380 GET foo
```

The `web` HTTP API requires a bearer token by default — `auth-jwt` is enabled with `secret_file "./data/keys/jwt.secret"` (load-or-create, 0600; there is no shipped known secret). Crypto and backup keys use the same stable key-file pattern under `./data/keys/`, so first boot works and later boots reuse the same keys. There is no CLI subcommand to mint a token (the CLI only covers `kv`/`secret`/`object`/`compliance`/`search`), so the fastest way to see the authenticated HTTP path working is [`examples/full_server`](examples/full_server), which issues a real JWT via `auth-jwt.Issue(...)` in code and then makes live authenticated `PUT`/`GET` requests against `/api/kv` and `/api/buckets`:

```bash
go run ./examples/full_server
```

For unauthenticated HTTP experimentation on loopback, disable `auth-jwt` in your own copy of the manifest (`enabled false`) — optional dependencies are real in v2.1, so `web` boots without it and logs an explicit warning. Non-loopback without auth is still refused.

### Use the embedded CLI

```bash
go run ./cmd/velocity kv put greeting "hello velocity"
go run ./cmd/velocity kv get greeting
go run ./cmd/velocity secret set api-key s3cr3t
go run ./cmd/velocity object put docs readme.txt ./README.md
go run ./cmd/velocity compliance audit-verify
go run ./cmd/velocity search query "hello"
```

The embedded CLI boots the manifest plugin set (minus `web`/`resp`/`scheduler`, which a one-shot command must not bind or fire) for the duration of one command, then shuts down — it works while the daemon is running. `cmd/velocity-kv` is the lightweight profile: kernel + storage + kv only. See [`examples/cli_shell_demo/run.sh`](examples/cli_shell_demo/run.sh) for a complete, runnable walkthrough of every command.

### Use it as a Go library

```go
import (
    "context"
    "github.com/oarkflow/velocity/v2/kernel"
    "github.com/oarkflow/velocity/v2/api"
    storagelsm "github.com/oarkflow/velocity/v2/plugins/storage-lsm"
    "github.com/oarkflow/velocity/v2/plugins/kv"
)

manifest := kernel.Manifest{Plugins: []kernel.PluginSpec{
    {Name: "storage-lsm", Enabled: true, Config: map[string]any{"dir": "./data"}},
    {Name: "kv", Enabled: true},
}}
k := kernel.New(manifest)
k.Boot(context.Background(), []api.Plugin{storagelsm.New(), kv.New("storage-lsm")}, manifest.Enabled())

svc := k.Registry().MustLookup("kv").(api.KVService)
svc.Put(context.Background(), "greeting", []byte("hello"))
value, _, _ := svc.Get(context.Background(), "greeting")
```

See [`examples/kv_basic`](examples/kv_basic) for the full runnable version, and every other `examples/*` directory for the same pattern applied to every subsystem.

---

## Architecture

### The kernel does almost nothing — on purpose

`v2/kernel` provides exactly four things, and has zero knowledge of KV, objects, SQL, or anything else concrete:

1. **Plugin lifecycle** — `Name()/Version()/Dependencies()/Init()/Start()/Stop()/Health()`, booted in dependency order (a real topological sort, cycle-detected), shut down in reverse order.
2. **Service registry** — plugins `Provide()` a named service (an interface implementation); other plugins `Lookup()`/`MustLookup()` it by name.
3. **Event bus** — synchronous pub/sub for cross-cutting concerns (compliance, replication, notifications all *observe* KV/object mutations via events, without KV/object ever importing them).
4. **Scoped config** — each plugin gets only its own slice of the BCL manifest's config, validated against a strict schema (unknown key / wrong type = boot error, never a silent default).

Everything else — every feature this document describes — lives in a plugin under `plugins/`, built against the interfaces in `api/`. The kernel itself imports only the standard library and `api` (the BCL manifest loader lives in `kernel/manifestbcl`). Boot is rollback-safe, reload is atomic with factory-owned instances, subscriptions are tracked and cleaned up, plugin facades are capability-scoped and invalidated on Stop, and events carry a kernel-authenticated source. Plugins register via descriptors (`kernel.RegisterDescriptor`, blank-import pattern); `internal/bootstrap` registers the built-ins the same way third parties do.

### Two different namespaces: plugin names vs. service names

This trips people up once, so it's worth being explicit:

- **Plugin `Name()`** (e.g. `"storage-lsm"`, `"storage-mem"`) is used only for `Dependencies()` — boot ordering.
- **Service name** (e.g. `"storage"`) is used only for `Registry.Provide`/`Lookup` — runtime wiring.

Both `storage-lsm` and `storage-mem` provide the **same** service name, `"storage"`. Every plugin that needs storage (`kv`, `object`, `secret`, `compliance`, ...) looks up `"storage"`, never `"storage-lsm"` directly. **Swapping the backend is flipping two `enabled` flags in the manifest — nothing else changes.** The same pattern applies to `crypto-xchacha`/`crypto-fips` (both provide `"crypto"`).

### Optional dependencies

A plugin can declare `OptionalDependencies()` (e.g. `web` optionally depends on `auth-jwt`, `iam`, `metrics`) — if that plugin is enabled, boot order is still deterministic (no race on which Init runs first); if it isn't enabled, the dependent plugin simply runs without that capability (usually returning a clear "not configured" error instead of a panic).

### Full service-name table

| Service name | Interface | Provided by |
|---|---|---|
| `storage` | `api.StorageBackend` | `storage-lsm` or `storage-mem` |
| `crypto` | `api.CryptoProvider` | `crypto-xchacha` or `crypto-fips` |
| `kv` | `api.KVService` | `kv` |
| `object` | `api.ObjectService` | `object` |
| `secret` | `api.SecretService` | `secret` |
| `sql` | `api.SQLEngine` | `sql` |
| `auth.jwt` / `auth.ldap` / `auth.oidc` / `auth.sts` | `api.AuthProvider` | respective `auth-*` plugin |
| `mfa` | `api.MFAProvider` | `auth-mfa` |
| `compliance` | `api.ComplianceService` | `compliance` |
| `breakglass` | `api.BreakGlassService` | `compliance` |
| `iam` | `api.IAMService` | `iam` |
| `backup` | `api.BackupService` | `backup` |
| `envelope` | `api.EnvelopeService` | `envelope` |
| `erasure` | `api.ShardStore` | `erasure` |
| `cluster` / `replication.transport` | `api.ClusterMembership` / `api.ReplicationTransport` | `replication` |
| `search.fulltext` / `search.vector` / `search.graph` / `search.entities` | `api.SearchIndex` / `api.VectorIndex` / `api.GraphStore` / `api.EntityExtractionService` | `search` |
| `list` / `set` / `hash` / `zset` / `pubsub` | `api.ListService` / `api.SetService` / `api.HashService` / `api.SortedSetService` / `api.PubSubService` | `redisdata` |
| `document` | `api.DocumentService` | `document` |
| `configio` | `api.ConfigIOService` | `configio` |
| `sandbox` | `api.SandboxService` | `sandbox` |
| `notifications` | `api.NotificationService` | `notifications` |
| `lock` | `api.LockService` | `lock` |
| `extractor` | `api.ExtractorService` | `extractor` |
| `metrics` | `api.MetricsSink` | `metrics` |
| `operation` | `api.OperationRegistry` | `operation` |
| `workflow` | `api.WorkflowService` | `workflow` |
| `queue` | `api.QueueService` | `queue` |
| `scheduler` | `api.SchedulerService` | `scheduler` |
| `pubsub-log` | `api.PubSubLogService` | `pubsub` |
| `webhook` | `api.WebhookService` | `webhook` |
| `subprocess` | `api.SubprocessService` | `subprocess` |
| `wasmactivity` | `api.WasmActivityService` | `wasmactivity` |
| `raft` | `api.RaftService` | `raft` |
| `keyspace` | `api.KeyspaceService` | `redisdata` |

---

## Plugin catalog

### Storage engines

Two interchangeable `"storage"` providers, both implementing `api.StorageBackend` (`Get/Put/Delete/Batch/Scan/Snapshot/Close`):

- **`storage-lsm`** — a real LSM engine: WAL with configurable fsync (`fsync_mode: "full"` for real power-loss survival via `F_FULLFSYNC`, or `"posix"`/`"fast"` for plain `fsync(2)`, matching SQLite's actual default guarantee — see [Benchmarks](#benchmarks)), group-commit (concurrent writers' fsyncs coalesce — 25x fewer syscalls under load, verified), optional commit coalescing (`commit_interval` — one fsync per interval covers every staged write, bounded staleness, `Engine.Sync()` as the durability barrier), memtable → immutable SSTable flush, Bloom filters, tiered compaction. Crash-recovery, torn-write tolerance, and crash-during-flush are all directly tested (`v2/productiontest/`).
- **`storage-mem`** — pure in-memory, zero durability, for tests/embedding/pure-cache use.

```go
storagelsm.New() // constructor
// config: dir, always_sync, fsync_mode ("full"|"posix"|"fast"), commit_interval (e.g. "1ms", 0=off), checkpoint_interval, reap_interval
```

### Key-Value

`plugins/kv` — `api.KVService`: `Put/PutWithTTL/Get/Delete/Exists/Incr/Keys(glob)/Scan(paginated)`.

```go
kv.New(storageDep string) // e.g. kv.New("storage-lsm")
```

- **Optional encryption-at-rest**: `config.encrypt: true` seals every value via the looked-up `"crypto"` service before writing (key itself used as AAD, so ciphertext can't be silently swapped between keys). Off by default — zero behavior change unless enabled. `Init` fails loudly if `encrypt: true` but no crypto plugin is enabled — never silent plaintext.
- **External watch API**: implements `api.Watchable` — `Watch(ctx, prefix)` returns a channel of `ChangeEvent`s for external subscribers (exposed over HTTP via `GET /api/watch?prefix=...&source=kv`, Server-Sent Events).
- Publishes `kv.put`/`kv.delete` events on every mutation, observed by `compliance`, `notifications`, and `replication` without `kv` knowing they exist.

Full example: [`examples/kv_basic`](examples/kv_basic).

### Object storage (S3-compatible)

`plugins/object` — `api.ObjectService`: buckets, versioning, `PutObject/GetObject/HeadObject/GetObjectRange/CopyObject/DeleteObject/ListObjects`, multipart upload (`InitiateMultipart/UploadPart/CompleteMultipart/AbortMultipart`), Object Lock (`PutRetention` with `LockGovernance`/`LockCompliance`), lifecycle rules (`SetLifecycle`).

```go
object.New(storageDep string)
// config: encrypt (bool), use_erasure_for_large_objects (bool), erasure_threshold_bytes (int)
```

- **True range reads**: bodies are chunked into fixed-size blocks at write time; `GetObjectRange` only reads the overlapping blocks (a 100-byte range out of a 20MB object reads ~262KB, not 20MB — verified via byte-counting test).
- **Optional erasure-coded large objects**: bodies over `erasure_threshold_bytes` route through the `erasure` plugin's `ShardStore` instead of a plain block, giving self-healing durability for large blobs.
- **Optional encryption**: same `encrypt` config as `kv`, with per-block AAD so range reads stay efficient even when encrypted.
- Real AWS SigV4 verification available via `plugins/s3auth` (a stateless library, wired into `web`).

Full example: [`examples/object_storage`](examples/object_storage).

### Secrets & Encryption

- **`secret`** — `api.SecretService`: `Set/Get(version)/Versions/Delete/Rotate`. Every value is versioned and sealed via the looked-up `"crypto"` service — this is mandatory (the plugin fails to boot without a crypto plugin enabled), unlike `kv`/`object` where encryption is opt-in. Also has Shamir secret-sharing (`SplitMasterKey`/`CombineMasterKey`/`RotateMasterKeyViaShares`, K-of-N threshold) as admin-facing methods on the concrete plugin type.

  ```go
  secret.NewPlugin(storageDep, cryptoDep string)
  ```

- **`crypto-xchacha`** (default) — XChaCha20-Poly1305 AEAD. **`crypto-fips`** — AES-256-GCM + PBKDF2 with FIPS-style iteration/salt validation. Both implement `api.CryptoProvider` (`Encrypt/Decrypt/EncryptStream/DecryptStream`) and refuse to load with `enabled: false` rather than silently no-op-ing to plaintext. On Apple Silicon, FIPS/AES is *faster* than XChaCha20 (hardware AES-NI) — see [Benchmarks](#benchmarks).

Full example: [`examples/secrets_and_crypto`](examples/secrets_and_crypto).

### Authentication & Authorization

Four independent `api.AuthProvider` implementations (`Authenticate` + `Authorize`), each registered under its own service name so multiple can run simultaneously:

| Plugin | Service | Notes |
|---|---|---|
| `auth-jwt` | `auth.jwt` | Real `golang-jwt/jwt/v5`. **`Init` refuses to start without an explicit `secret` config** — no default/fallback secret exists anywhere in the code (this closes a critical vulnerability class v1 shipped with). Also implements `api.TokenIssuer` (`IssueToken`) for minting sessions after a non-JWT login. |
| `auth-ldap` | `auth.ldap` | Hand-rolled BER/ASN.1 LDAP client — real bind/search/unbind over TCP/TLS. |
| `auth-oidc` | `auth.oidc` | Real OIDC discovery, JWKS fetch+refresh, RSA/ECDSA/x5c signature verification. |
| `auth-sts` | `auth.sts` | Assume-role (direct, and real OIDC/LDAP-federated — configured via `NewWithDeps(oidcDep, ldapDep)`), session issue/validate/revoke. |
| `auth-mfa` | `mfa` | RFC 4226 (HOTP) / RFC 6238 (TOTP), verified against the official RFC 6238 test vector. `api.MFAProvider`: `GenerateSecret/ValidateCode`. |

Full example: [`examples/auth_stack`](examples/auth_stack).

### Compliance, Audit & IAM

- **`compliance`** — `api.ComplianceService`: a real SHA-256 hash-chained, tamper-evident audit log (`Record`/`VerifyChain`); classification/residency/lineage/masking (full/partial/redact) as managed, queryable capabilities; rule-pack import; violations tracking with rate-limited webhook alerts. `ApplyRetention`/`RecordConsent`/`Anonymize` **error loudly if unwired rather than silently succeeding** (a v1 bug, deliberately not repeated here). Also implements `api.BreakGlassService` (emergency access grants with enforced segregation-of-duties — an approver can never be the requestor — and every grant/revoke is itself audited).
- **`iam`** — `api.IAMService`: persisted (not in-memory) policies with wildcard action/resource matching (`"kv:*"` matches `"kv:Put"`), explicit-Deny-always-wins, implicit-deny-by-default — both security-critical properties are directly tested.

Full example: [`examples/compliance_and_audit`](examples/compliance_and_audit).

### Reliability: Backup, Envelope, Erasure, Replication

- **`backup`** — `api.BackupService`: HMAC-signed `Backup/Restore/Export/Import`. A tampered backup is rejected outright — zero partial data applied, verified by test.
- **`envelope`** — `api.EnvelopeService`: a chain-of-custody evidence system (ported faithfully from v1) — sealed containers with a real hash-chained custody ledger, tamper-evident export/import, bundle envelopes referencing multiple resources (`kv`, `secret`, inline).
- **`erasure`** — `api.ShardStore`: real GF(2^8) Reed-Solomon-style erasure coding (`StoreShards/ReadShards/VerifyShards/HealShards`) plus a background self-healing scan loop. Correctly reconstructs up to its configured parity limit and correctly *refuses* (never silently corrupts) beyond it.
- **`replication`** — gossip membership + async replication that actually applies writes (dedup, per-key last-writer-wins, echo suppression), HMAC-authenticated when `cluster_token` is set; non-loopback without a token is refused. **Honest scope**: LWW is clock-skew sensitive; no anti-entropy/version vectors yet.
- **`raft`** — Raft consensus with token/mTLS-authenticated RPC, persist-before-ack, membership basics (`AddPeer`/`RemovePeer`) and `Snapshot()`. **Honest scope**: not joint consensus; no InstallSnapshot/compaction, PreVote, or ReadIndex yet.

Full examples: [`examples/backup_restore`](examples/backup_restore), [`examples/envelope_custody`](examples/envelope_custody), [`examples/erasure_resilience`](examples/erasure_resilience), [`examples/replication_cluster`](examples/replication_cluster).

### SQL

`plugins/sql` — `api.SQLEngine` (`Exec/Query/Begin`) atop `api.KVService` (works with any KV backend, not tied to one storage engine), **plus a real `database/sql/driver` adapter** (`sql.Open(engine)` via `stddriver.go`, using the standard `driver.Connector` pattern).

Supported: `CREATE TABLE` (including composite primary keys), `INSERT/UPDATE/DELETE`, `SELECT` with `WHERE` (`=, !=, <, >, <=, >=, AND, OR, NOT, IS NULL, LIKE, IN, BETWEEN`), `ORDER BY`/`LIMIT`/`OFFSET`, `GROUP BY` + `COUNT/SUM/AVG/MIN/MAX`, `INNER`/`LEFT JOIN` (LEFT JOIN correctly includes `nil`-valued unmatched columns, verified through a real `database/sql` NULL round-trip), non-correlated and **correlated** subqueries (including `EXISTS`/`NOT EXISTS`), `UNION`/`UNION ALL`, transactions.

**Indexing**: every declared column gets an automatically-maintained equality index, plus an order-preserving range index for `>`, `<`, `>=`, `<=`, `BETWEEN`, and prefix `LIKE` — correctness-verified against independently-computed full-scan ground truth on mixed insert/update/delete workloads. Range/inequality queries on an indexed column no longer do a full table scan: the index walk seeks straight to the query's lower bound inside the storage backend (via an optional capability; backends without it skip forward instead — both verified result-identical), decodes entries from the iterator's native bytes, and stops at the high bound, so only the entries inside the query's value range are ever visited (see [Benchmarks](#benchmarks) for real before/after numbers). On the row side, candidate rows are decoded by a hand-rolled JSON decoder whose escape-free strings share one per-row backing buffer, candidate fetches recycle a single read buffer across the batch, and — when a statement provably cannot be correlated against (`plugins/sql/exec.go`'s `stmtUnqualifiable`) — the per-row qualified-key duplicates are skipped outright; every one of these paths is guarded by parity tests against the paged ground-truth route.

```go
sql.NewPlugin(kvDep string)
```

Full example: [`examples/sql_demo`](examples/sql_demo) (covers both the native `api.SQLEngine` API and the stdlib `database/sql` path).

### Search & Knowledge Graph

`plugins/search` provides four services from one plugin:

- **`search.fulltext`** (`api.SearchIndex`) — inverted-index full-text search with phrase and negative-term query support. Query evaluation runs against an **in-memory postings index** (`search.in_memory_index`, default `true`): all posting lists are kept in RAM, kept in lock-step with the durable KV layer by `Index`/`Remove`, and rebuilt by a one-time warmup scan that `Start` kicks off in the background at boot (a query racing the warmup simply waits for it, so results are identical; a failed background warmup is retried synchronously on the first query) — term queries then never touch storage at all (committed benchmark: ~72µs over 2,000 docs, down from ~8.2ms). Phrase filtering keeps per-document texts out of RAM: large candidate sets are filtered in one KV stream pass, and repeated phrase queries hit a finite, write-invalidated result cache. The tradeoffs — postings memory, phrase-cache hit-rate dropping to zero while writes are happening, and the fact that writes made AROUND the search plugin directly into `search/ft/idx/*` don't appear in RAM until the next restart — are documented in `plugins/search/fulltext.go`'s package-level explanation. `search.in_memory_index=false` restores the pure scan path (zero extra memory, identical results).
- **`search.vector`** (`api.VectorIndex`) — a genuine multi-layer HNSW vector index (greedy descent + beam search), measured at 100% recall against brute-force ground truth in testing.
- **`search.graph`** (`api.GraphStore`) — entities/relations/BFS traversal.
- **`search.entities`** (`api.EntityExtractionService`) — regex/pattern-based NER (25 rules: email, URL, date, money, phone, SSN, etc. — not a machine-learning model, faithfully matching v1's real approach), Jaro-Winkler entity resolution (merges near-duplicate surface forms), sliding-window text chunking.

```go
search.NewPlugin(kvDep string)
```

Full example: [`examples/search_and_kg`](examples/search_and_kg).

### Redis-compatible layer

Two plugins that together make Velocity speak real Redis:

- **`redisdata`** — `api.ListService`/`SetService`/`HashService`/`SortedSetService`/`PubSubService`: Lists (O(1) push/pop via head/tail index counters), Sets/Hashes (O(1) point ops), Sorted Sets (O(1) score lookup + ordered range via a byte-sortable float encoding), Pub/Sub (in-memory, non-blocking fan-out, matching real Redis's no-persistence semantics).
- **`resp`** — a **real RESP2 wire-protocol server** (hand-implemented parsing/encoding, no third-party RESP library), listening on `:6380` by default. Supports `PING/ECHO/SELECT`, `GET/SET(EX/PX/NX/XX)/DEL/EXISTS/EXPIRE/TTL/INCR/DECR/INCRBY/DECRBY/KEYS`, all `L*`/`S*`/`H*`/`Z*` list/set/hash/sorted-set commands, and `PUBLISH`/`SUBSCRIBE` (real subscriber-mode streaming).

  **Verified against a real, installed Redis 8.10.2** using the real `redis-cli` binary and the real `go-redis/v9` client library — not a mock. Real, repeated, head-to-head benchmark result: Velocity's RESP server was **not slower than real Redis** for GET/SET/INCR/LPUSH/SADD on this machine (5-10% faster, consistently, across 3 independent re-runs). See [`benchmarks/comparison/redis/RESULTS.md`](benchmarks/comparison/redis/RESULTS.md) for the full, honest analysis — including what this does **not** mean (no Lua, transactions, cluster mode, or pipelined-throughput testing yet).

```go
redisdata.NewPlugin(storageDep string)
resp.NewPlugin(kvDep string) // config: addr (default ":6380")
```

```bash
redis-cli -p 6380 SET foo bar
redis-cli -p 6380 LPUSH mylist a b c
redis-cli -p 6380 LRANGE mylist 0 -1
```

### HTTP / S3 API server (`web`)

`plugins/web` — a dependency-free `net/http`-based gateway (Go 1.22+ method+wildcard `ServeMux`, no third-party router) with a **build-time-enforced route-uniqueness check** (this closes a real duplicate-route bug v1 shipped with).

```go
web.NewPlugin(kvDep, objectDep, authDep string) // config: addr, s3_access_key, s3_secret_key
```

Optional JWT-bearer auth (logs an explicit warning if no auth provider is configured — never silently looks secure). Optional SigV4 auth alongside Bearer (both work simultaneously).

**Routes** (grouped by area — every optional-service-backed route returns a clean `501` if that service isn't configured, never a panic or hang):

- **KV**: `PUT/GET/DELETE /api/kv/{key}`, `GET /api/watch?prefix=&source=kv|object` (Server-Sent Events)
- **Object/S3**: `PUT /api/buckets/{bucket}`, `PUT/GET/DELETE /api/buckets/{bucket}/objects/{key}` (GET respects `Range:` header), `HEAD .../{key}`, `GET /api/buckets/{bucket}/objects` (list), `PUT .../{key}/copy`, multipart (`POST .../uploads`, `PUT .../uploads/{id}/{part}`, `POST .../uploads/{id}/complete`, `DELETE .../uploads/{id}`), `PUT /api/buckets/{bucket}/lifecycle`
- **Auth**: `POST /api/auth/login/oidc`, `POST /api/auth/login/ldap` (bridges to a real JWT session via `api.TokenIssuer` if `auth-jwt` is configured), `POST /api/auth/sts/assume-role`, `POST /api/auth/mfa/enroll`, `POST /api/auth/mfa/validate`
- **IAM**: `GET/PUT/DELETE /api/iam/policies[/{name}]`, `POST /api/iam/policies/{name}/attach|detach`, `POST /api/iam/evaluate`
- **Compliance/break-glass**: `GET/PUT /api/compliance/classification/{resource}`, `GET /api/compliance/violations`, `POST /api/compliance/rulepacks`, `POST /api/breakglass/grant`, `POST /api/breakglass/revoke/{id}`
- **Notifications**: `POST/GET /api/notifications/rules`, `DELETE /api/notifications/rules/{id}`
- **Knowledge graph**: `POST /api/kg/entities`, `POST /api/kg/relations`, `GET /api/kg/traverse/{start}`
- **Metrics**: `GET /metrics` (Prometheus exposition format)

Full example: [`examples/full_server`](examples/full_server).

### JSON documents & dot-notation access

`plugins/document` — `api.DocumentService`: store a whole JSON document (`SetJSON`/`GetJSON`) or read/write a single nested field by dot-notation path, without loading and re-saving the document by hand.

```go
document.NewPlugin(storageDep string)
```

```go
doc.Set(ctx, "config", "database.connection.host", "localhost") // creates intermediate objects
doc.Set(ctx, "config", "database.connection.port", 5432)
host, ok, _ := doc.Get(ctx, "config", "database.connection.host") // "localhost", true
doc.Set(ctx, "config", "tags.0", "primary")   // array index — arrays are indexed, never auto-extended
doc.Delete(ctx, "config", "database.connection.port")
```

Numbers decode via `json.Number` (not Go's default `float64`), so large integers round-trip exactly with no precision loss. `Get` on a missing path returns `(nil, false, nil)` — not an error; a path continuing past the wrong value type (e.g. indexing into a string) returns a distinct, wrapped error so callers can tell "not found" apart from "your path is wrong for this document's shape."

### Config import/export (.env, JSON)

`plugins/configio` — `api.ConfigIOService`: move data between a `kv` namespace and common config file formats.

```go
configio.NewPlugin(kvDep string)
```

```go
env, _ := cfg.ExportEnv(ctx, "app.")       // every kv key under "app." -> UPPER_SNAKE_CASE .env lines, sorted, correctly quoted
n, _ := cfg.ImportEnv(ctx, "app2.", env)   // round-trips byte-for-byte, including quoted/special-character values

n, _ = cfg.ImportJSON(ctx, "cfg.", []byte(`{"db":{"host":"x","port":5432}}`))
// writes cfg.db.host="x", cfg.db.port="5432" — nested objects flatten to dot-notation,
// arrays flatten to indexed keys, numbers preserve exact textual form via json.Number
```

### Secure sandboxed command execution

`plugins/sandbox` — `api.SandboxService`: run an external command with real, layered security controls — this is v2's actual implementation of the "secrets → env vars → sandboxed subprocess" pattern v1 only ever referenced in an example (`examples/secretr_exec_env_demo`) and never built (v1's own `docs/LIMITATIONS.md` flags the `secretr` command as missing).

```go
sandbox.NewPlugin() // config: allowed_commands ([]string, REQUIRED — no wildcard default), default_timeout, default_max_output_bytes
```

```go
res, err := sb.RunWithSecrets(ctx, secretService, []string{"db_password"}, "/usr/local/bin/migrate", []string{"up"}, api.SandboxOptions{
    Timeout: 30 * time.Second,
})
// db_password's value is injected as env var DB_PASSWORD for this subprocess only —
// never written to disk, never in a log line, never in res or err.
```

Security properties, each independently verified by test (including a hand-written verification I ran myself, not just the plugin's own tests):

- **No shell interpretation, ever** — arguments are passed as a literal array to `exec.CommandContext`, never through `/bin/sh -c`. An argument containing `; rm -rf /` is inert text to the target program, not a second command.
- **Explicit command allowlist** — `Run` refuses anything not in the configured `allowed_commands`, checked *before* any process is spawned. An empty/unset allowlist means every call is refused — there is no default-allow.
- **Explicit environment only** — the subprocess never inherits the host process's environment; only `SandboxOptions.Env` (plus resolved secrets, for `RunWithSecrets`) is visible to it.
- **Automatic OS-level sandboxing when available** — on macOS, real `sandbox-exec` (Seatbelt) confinement is detected and used automatically (verified live on this machine: `SandboxResult.Mode == SandboxModeOSLevel`); when no OS sandbox tool is found, it falls back to the Go-level controls above and honestly reports `SandboxModeRestricted` — never claims stronger isolation than it actually applied.
- **Bounded output, enforced timeout, isolated working directory** — a runaway or hanging subprocess can't exhaust memory or block forever, and never runs in the host process's own working directory by default.

### Utilities: Lock, Extractor, Notifications, Metrics

- **`lock`** — `api.LockService`: TTL-based distributed locking (`Acquire/Release/Renew/IsLocked`) atop `kv`.
- **`extractor`** — `api.ExtractorService`: real content extraction for plain text, Markdown, HTML, JSON, CSV, PDF (pure-Go), DOCX (ZIP+XML), XLSX (ZIP+XML), and `.eml` email (with correct quoted-printable/base64 decoding and nested-multipart/attachment handling — a real pre-existing decoding bug was found and fixed here).
- **`notifications`** — `api.NotificationService`: bucket/KV event webhooks with an 8-worker pool and retry-with-backoff, so a slow webhook target never blocks the publisher.
- **`metrics`** — `api.MetricsSink`: genuine Prometheus text-exposition format (`# HELP`/`# TYPE`, correct histogram buckets).

Full examples: [`examples/lock_and_extractor`](examples/lock_and_extractor), [`examples/notifications_webhook`](examples/notifications_webhook).

### Operations platform (v2.1)

Any kind of activity or operation goes through one typed registry with veto-capable interceptors — see [`docs/OPERATIONS.md`](docs/OPERATIONS.md) for the full reference and [`examples/operations_e2e`](examples/operations_e2e) for a runnable end-to-end proof (BCL workflow → durable queue → subprocess activity → SQL virtual-table query → signed webhook, with saga compensation asserted in its test).

- **`operation`** — `api.OperationRegistry`: typed operations (schema-lite input/output, timeout, retry policy, required capabilities, idempotency keys) with an interceptor chain (auth/quota/rate-limit/audit/tracing) that can veto. Adapters dispatch the same operation from HTTP, CLI, cron, queue, workflow, webhook, and SQL table functions.
- **`workflow`** — BCL-defined durable workflows: DAG, saga compensation in reverse completion order, retries/backoff, timers, human approval, signals, child workflows, versioned definitions, idempotent starts. Unknown BCL keys/kinds/deps/cycles are loud errors.
- **`queue`** — durable job queue: visibility-timeout leases, DLQ, priorities, per-tenant fairness, idempotent enqueue.
- **`scheduler`** — persistent cron (5-field) / one-shot / interval scheduling with a fencing lease (stale leaders are refused).
- **`pubsub`** — durable revision-ordered pub/sub + CDC log (`pubsub-log` service): tenant topics, consumer offsets, replay.
- **`webhook`** — signed webhooks in/out (HMAC, replay window, delivery log) with an SSRF guard that refuses private targets at subscribe and dial time unless explicitly allowed.
- **`subprocess`** — external plugin runtime: framed JSON RPC over stdin/stdout, versioned handshake, capability permissions, timeout/process-group kill. Example: [`examples/subprocess_plugin`](examples/subprocess_plugin).
- **`wasmactivity`** — sandboxed activities. **Honest limit**: no WASM runtime dependency is bundled, so a real `.wasm` module is header-validated then refused with `ErrWasmRuntimeUnavailable` — never faked. The supported path is sandbox-exec with a resolved-path allowlist.
- **`conformance/`** — plugin conformance kit (`conformance.RunPluginTests`): identity, config-schema, capabilities, lifecycle/shutdown. All built-in operations plugins and the external subprocess example pass it.

---

## CLI reference

`cmd/velocity` — an embedded CLI (boots the kernel for one command, then exits):

```bash
go run ./cmd/velocity kv put <key> <value>
go run ./cmd/velocity kv get <key>
go run ./cmd/velocity kv delete <key>

go run ./cmd/velocity secret set <name> <value>
go run ./cmd/velocity secret get <name> [version]

go run ./cmd/velocity object put <bucket> <key> <file-path>
go run ./cmd/velocity object get <bucket> <key> [version] -o <output-path>
go run ./cmd/velocity object list <bucket> [prefix]

go run ./cmd/velocity compliance audit-verify

go run ./cmd/velocity search index <key> <json-fields>
go run ./cmd/velocity search query <query> [limit]
```

Every command accepts `--manifest <path>` (default `config/velocityd.example.bcl`). `velocityd` also has `validate`, `list-plugins`, `help`, and `version` subcommands; unknown commands/flags exit 2 and never boot the server. `cmd/velocity-kv` (lightweight profile) supports `put/get/del/keys` and a REPL. See [`examples/cli_shell_demo/run.sh`](examples/cli_shell_demo/run.sh) for a complete shell script exercising every command end-to-end.

---

## Server daemon & manifest reference

`cmd/velocityd` boots every plugin whose block sets `enabled true` in a [BCL](https://github.com/oarkflow/bcl) manifest (loaded via [`github.com/oarkflow/config`](https://github.com/oarkflow/config)) and runs until `SIGINT`/`SIGTERM`. Two reference manifests are provided:

- [`config/velocityd.example.bcl`](config/velocityd.example.bcl) — all 42 registered plugins present, 27 enabled by default; alternates/add-ons (`storage-mem`, `crypto-fips`, `auth-ldap/oidc/sts/mfa`, `replication`, `raft`, `erasure`, `sandbox`, `subprocess`, `wasmactivity`, …) are opt-in. Garbage manifests and unknown plugin names are loud errors; booting zero plugins is refused unless `-allow-empty`.
- [`config/velocityd.minimal.bcl`](config/velocityd.minimal.bcl) — just `storage-mem` + `kv`, demonstrating the minimal-deployment story.

Each plugin is a repeated, labeled `plugin "<name>" { ... }` block — the label is the plugin name, not a `name` field inside it:

```hcl
plugin "storage-lsm" {
  enabled true
  config {
    dir "./data"
    fsync_mode "full"
  }
}

plugin "crypto-xchacha" {
  enabled true
  config {
    key_file "./data/keys/crypto.key"
  }
}

plugin "kv" {
  enabled true
  config {
    encrypt false
  }
}

plugin "auth-jwt" {
  enabled true
  config {
    secret_file "./data/keys/jwt.secret"
  }
}

plugin "web" {
  enabled true
  config {
    addr "127.0.0.1:8090"
  }
}

plugin "resp" {
  enabled true
  config {
    addr "127.0.0.1:6380"
    password ""
  }
}
```

Both `cmd/velocityd` and `cmd/velocity` boot from the descriptor registry (`kernel.BootRegistered`); `internal/bootstrap` registers the built-ins via descriptors, and third-party plugins join with one blank import. `bootstrap.AllPlugins(manifest)` remains as a compatibility shim for embedders.

---

## Examples

Twenty-six example programs under [`examples/`](examples/) (most with their own `README.md`):

| Example | Demonstrates |
|---|---|
| [`kv_basic`](examples/kv_basic) | Put/Get/TTL/Incr/Delete/Keys/paginated Scan |
| [`object_storage`](examples/object_storage) | Buckets, versioning, HEAD, range reads, copy, retention |
| [`secrets_and_crypto`](examples/secrets_and_crypto) | Versioned secrets, rotation, direct encrypt/decrypt |
| [`sql_demo`](examples/sql_demo) | JOINs, GROUP BY, correlated EXISTS, transactions, `database/sql` |
| [`search_and_kg`](examples/search_and_kg) | Full-text, HNSW vectors, graph traversal, NER |
| [`compliance_and_audit`](examples/compliance_and_audit) | Audit chain, classification, masking, break-glass |
| [`backup_restore`](examples/backup_restore) | Round-trip, tamper rejection, prefix-scoped export |
| [`envelope_custody`](examples/envelope_custody) | Sealed custody chain, tamper rejection, bundles |
| [`auth_stack`](examples/auth_stack) | JWT issue/verify, RBAC, real TOTP MFA |
| [`replication_cluster`](examples/replication_cluster) | Two-node gossip join/leave, consistent-hash routing |
| [`erasure_resilience`](examples/erasure_resilience) | Corrupt → detect → reconstruct → heal |
| [`full_server`](examples/full_server) | Loopback HTTP server, unauthenticated request rejection, authenticated requests |
| [`notifications_webhook`](examples/notifications_webhook) | Real webhook delivery |
| [`lock_and_extractor`](examples/lock_and_extractor) | Lock contention/TTL, multi-format extraction |
| [`cli_shell_demo`](examples/cli_shell_demo) | Every CLI subcommand, end to end, as a shell script |
| [`operations_e2e`](examples/operations_e2e) | BCL workflow → queue → subprocess activity → SQL vtab → signed webhook + saga compensation |
| [`kernel_reload`](examples/kernel_reload) | Local plugin descriptors, typed services, strict config, atomic reload and invalid-reload preservation |
| [`scheduler_fencing`](examples/scheduler_fencing) | Durable one-shot/cron jobs, leader lease fencing, takeover, restart reload |
| [`subprocess_plugin`](examples/subprocess_plugin) | External plugin program (framed JSON RPC); build it, don't run it standalone |
| [`document_store`](examples/document_store) | JSON documents, dot-notation, indexes/query |
| [`config_import_export`](examples/config_import_export) | .env/JSON config import/export |
| [`cross_plugin_transactions`](examples/cross_plugin_transactions) | Cross-plugin transaction participants |
| [`multi_tenancy`](examples/multi_tenancy) | Tenant-scoped KV/object/search |
| [`raft_cluster`](examples/raft_cluster) | Raft election/replication |
| [`sandbox_exec`](examples/sandbox_exec) | Sandboxed command execution |
| [`tracing_demo`](examples/tracing_demo) | OpenTelemetry tracing (no-op without endpoint) |

Run any of them: `go run ./examples/<name>` (except `subprocess_plugin`, which is built and driven by the subprocess runtime; `cli_shell_demo` is `bash examples/cli_shell_demo/run.sh`).

---

## Benchmarks

Real, reproducible numbers — not estimates — committed in three places:

- [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) — internal microbenchmarks (crypto, KV, object, search).
- [`benchmarks/comparison/RESULTS.md`](benchmarks/comparison/RESULTS.md) — Velocity vs. real SQLite vs. real BoltDB.
- [`benchmarks/comparison/redis/RESULTS.md`](benchmarks/comparison/redis/RESULTS.md) — Velocity's RESP server vs. real Redis 8.10.2.
- [`benchmarks/SQLITE_COMPARISON.md`](benchmarks/SQLITE_COMPARISON.md) — **v2.1 SQL vs. SQLite** (mattn/go-sqlite3, WAL+NORMAL, prepared both sides): SQLite wins every row on the shared audit VM; losing rows and durability caveats are published, not hidden. Re-run on your hardware before quoting.

**Headline, honest findings** (Apple M2 Pro, go1.27.0, 2026-10-16 —
re-verify on your own hardware, `go test -bench=. ./benchmarks/...`):

| Comparison | Result |
|---|---|
| KV Get vs. SQLite / BoltDB | **34x / 4.3x faster** (127ns vs 4.3µs / 547ns) |
| KV Put, single, `fsync_mode: full` (true power-loss durability) vs. SQLite | 2.85ms — different durability guarantees, not a fair fight (nothing else on the table survives real power loss) |
| KV Put, single, `fsync_mode: posix` (fsync per write) | 25.7µs — beats SQLite wherever SQLite really commits (fresh unique inserts 42µs, rollback-journal 313µs); SQLite's warm-update 6.7µs does **not** pay a per-statement fsync (verified: `synchronous=FULL` costs the same as `OFF` there — see `benchmarks/comparison/RESULTS.md`) |
| KV Put, commit-coalescing mode (`commit_interval: 1ms`, bounded 1ms staleness) | **467ns/op; 5,000-key durable bulk load 1.5µs/key — 29x faster than SQLite** |
| Full-text search query (2,000 docs, worst-case multi-term + phrase) | **~72µs / 19 allocs** — 115x faster and ~490x fewer allocations than the previous per-key-KV scan (8.2ms / 10,315 allocs); postings warmed at boot in the background, repeated phrase queries hit a write-invalidated result cache; `search.in_memory_index: false` reverts |
| SQL indexed/scan query (`WHERE age > 50`, 10k rows) | Historical (2026-10-16, M2 Pro): 9.4ms / 59k allocs. v2.1 prioritized correctness (NULL logic, constraints, declared indexes, no global parse lock); scan-path allocations regressed vs that baseline and SQLite currently wins the SQL comparison — see `benchmarks/SQLITE_COMPARISON.md` |
| Scan pagination, 10-key page over 50k keys (v2.1, shared VM) | LSM **107,744 ns/op, 9,998 B/op, 16 allocs**; mem **1,635 ns/op, 1,928 B/op, 27 allocs** (audit baseline ~95-109ms / ~2.04MB per page) |
| Binary size, stripped (v2.1, linux/amd64) | `velocity-kv` **5,263,623 bytes** vs `velocityd` **21,909,767 bytes** (~24%) — see `docs/BUILD_PROFILES.md` |
| Redis GET/SET/INCR/LPUSH/SADD via real RESP wire protocol vs. real Redis 8.10.2 | **Not slower** (faster on GET/INCR/LPUSH); **pipelined SET throughput ~1.25x faster than Redis** (the previously-untested regime) — see caveats in the linked RESULTS.md |
| HNSW vector search, 1k → 10k vectors | 227µs → 188µs (sub-linear scaling) |

Every RESULTS.md file states its methodology and caveats explicitly — read them before quoting a number out of context.

---

## Testing & production readiness

- **77 packages** in the module. v2.1 verification (shared VM): `go vet ./...` clean; full test suite run in chunks (api/kernel/internal/conformance, all plugins, cmd/examples, productiontest); `-race` clean on kernel/sql/kv/search/resp/raft subsets. SQL semantics checked against a 28-case sqlite3 3.45.1 oracle battery.
- **`v2/productiontest/`** — whole-system tests beyond per-plugin unit tests:
  - Crash recovery: a real child process, `SIGKILL`ed mid-write at 5 randomized timings — every acknowledged write survives.
  - Corruption rejection: bit-flipped on-disk WAL bytes — the engine never returns wrong data.
  - Disaster recovery: full data-directory loss + backup restore into a fresh instance; a tampered backup is rejected with zero partial data applied.
  - Soak test: sustained concurrent load (30k+ KV keys, 6k+ objects), zero consistency mismatches, no goroutine leak.
  - Fuzzing: the SQL parser path and WAL record parser, run for real (millions of executions), zero panics.
- Several real bugs were found and fixed *by* this testing effort, not despite it — including a genuine `sync.Pool` misuse in the upstream `sqlparser` dependency that could corrupt an AST under concurrent use (v2.1: per-statement parser checkout from a pool — the global parse mutex is gone and statements parallelize), a data race in the compliance plugin's violation counter, and a nondeterministic column-ordering bug in the SQL `database/sql` adapter.

None of this substitutes for real production traffic. A passing test suite is strong evidence of correctness under the conditions tested — it is not the same claim as "battle-tested in production."

---

## Known limitations

Stated plainly, not hidden:

- **SQL**: no snapshot isolation (Tx = undo log, last-writer-wins; rollback can clobber concurrent commits — statement atomicity within one engine is guaranteed). Cursor materializes the limit-bounded result before first delivery. Strict type enforcement diverges from SQLite affinity by design. Unsupported constructs (e.g. `FOR UPDATE`, `UPDATE…FROM`, unknown collation/function) error loudly instead of being ignored. SQLite currently beats Velocity SQL in the published comparison.
- **WASM**: no WASM runtime dependency is bundled; real `.wasm` execution is refused (`ErrWasmRuntimeUnavailable`), sandbox-exec is the supported activity path.
- **Workflow**: branches execute sequentially in deterministic topological order; service state is in-memory authoritative with KV write-through/reload (multi-process writers need per-service fencing extended).
- **Raft/replication**: raft membership is not joint consensus, no InstallSnapshot/ReadIndex; replication LWW is clock-skew sensitive, no anti-entropy. Mixed-version raft clusters break (authenticated RPC envelope).
- **Identity**: API-key store, JWT revocation, and MFA replay/throttle state are in-memory only. OIDC PKCE exchange wiring remains caller-side.
- **Sandbox**: macOS profile untested on macOS; resource limits are Linux/prlimit-dependent; without bubblewrap namespaces it honestly reports restricted-env mode.
- **Storage**: Windows data-dir lock is a no-op; KV quota is O(tenant) scan; backup loads the whole dataset in RAM; erasure shards share one backend/disk (no placement).
- **`resp`**: no Lua scripting or cluster mode. `MULTI`/`EXEC` transactions are supported.
- **`iam`**: wildcard-pattern policies, no conditions/variables yet. Deny is fail-closed.
- **Extractor**: no non-`.eml` email formats, no legacy `.doc`/`.xls` binary formats (only modern OOXML `.docx`/`.xlsx`).
- **KV/object encryption is opt-in**, off by default — only `secret` and `envelope` encrypt unconditionally.
- **Breaking changes in v2.1** (no auto-migration): KV `kv/` namespace + tenant-bound encryption AAD; LSM `always_sync` defaults true and missing `dir` is an error; object escaped key layout; backup VBK2 format (VBK1 still readable) + persistent key required; document/erasure/envelope/redisdata tenant prefixes; crypto stream format (old streams unreadable); secret `secret2/` namespace (legacy read fallback); `kernel.LoadManifestBCL` moved to `kernel/manifestbcl`; SQL declared indexes replace auto-index-everything (legacy tables migrate on first write/REINDEX, `WithAutoIndexes(true)` compat opt-in). Back up before upgrading.
- **License**: no LICENSE file ships in this tree; none was invented for v2.1. Confirm licensing with the owner before redistribution.

---

## Relationship to v1

v1 (the original monolithic engine, at the repository root) is **untouched** and tagged in git as `v1-final` — a permanent rollback point. v2 is a separate Go module and does not import or depend on v1. Every feature identified as present in v1 has a tested v2 equivalent; where v2's architecture differs (plugin/microkernel vs. monolithic), that's a deliberate design change, not an oversight — see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full rationale.
