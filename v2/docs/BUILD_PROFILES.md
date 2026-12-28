# Build profiles

Velocity is one Go module; lightness comes from **entrypoints that
import only what they run**, not from build tags. A plugin that is
not imported is not in the binary — the linker cannot strip a plugin
that `internal/bootstrap` references, so lightweight binaries must
not import bootstrap.

## Profiles

| Binary | Imports | Use |
|---|---|---|
| `cmd/velocityd` | kernel + manifestbcl + internal/bootstrap (all built-in plugins) | full server daemon |
| `cmd/velocity` | kernel + manifestbcl + internal/bootstrap + preview + urfave/cli | embedded CLI |
| `cmd/velocity-kv` | kernel + plugins/kv + plugins/storage-lsm + plugins/storage-mem | lightweight KV-only profile |

`cmd/velocity-kv` proves the exclusion:

```sh
go list -deps ./cmd/velocity-kv | grep velocity/v2
# github.com/oarkflow/velocity/v2/kernel
# github.com/oarkflow/velocity/v2/plugins/kv
# github.com/oarkflow/velocity/v2/plugins/storage-lsm
# github.com/oarkflow/velocity/v2/plugins/storage-mem
```

No SQL, search, RESP, web, raft, OTel/gRPC, PDF, JWT, urfave/cli, or
the BCL/config stack. The kernel itself is dependency-free (stdlib +
`api` only); the BCL manifest loader lives in `kernel/manifestbcl`
so embedders who build a `kernel.Manifest` in code don't link it.
OpenTelemetry is isolated behind `plugins/tracing`: only binaries
that import that plugin (via bootstrap) ship OTel code.

## Measured sizes

`go build -trimpath -ldflags='-s -w'`, linux/amd64, go1.27.0. velocity-kv is ~24% of velocityd's size:

| Binary | Bytes |
|---|---|
| velocity-kv | 5,263,623 |
| velocityd | 21,909,767 |

Re-measure after plugin changes:

```sh
export PATH=$HOME/workspace/tools/go/bin:$PATH GOTOOLCHAIN=go1.27.0
go build -trimpath -ldflags='-s -w' -o /tmp/velocityd ./cmd/velocityd
go build -trimpath -ldflags='-s -w' -o /tmp/velocity-kv ./cmd/velocity-kv
ls -l /tmp/velocityd /tmp/velocity-kv
go list -deps ./cmd/velocity-kv | grep -cE 'opentelemetry|grpc|sqlparser|previewer|urfave'  # must be 0
```

## Adding a plugin to a profile

Plugins self-register with the kernel descriptor registry from their
package `init()` (`kernel.RegisterDescriptor` with a `Factory`).
Wiring one into `velocityd`/`velocity` is one blank-import line in
`cmd/velocityd/plugins.go` and the identical line in
`cmd/velocity/plugins.go`:

```go
_ "github.com/oarkflow/velocity/v2/plugins/operation"
```

Built-in plugins are declared in `internal/bootstrap/descriptors.go`
(descriptor + strict config schema + factory per plugin) and
registered by bootstrap's `init()`. A new lightweight profile is a
new `cmd/<name>/main.go` importing only the plugins it runs and
booting them with explicit instances (`kernel.Boot`) or local
descriptors (`kernel.WithDescriptors` + `BootRegistered`).
