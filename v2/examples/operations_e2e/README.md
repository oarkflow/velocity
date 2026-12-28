# operations_e2e

Phase D gate example, end to end:

```
BCL workflow -> durable queue -> subprocess activity ->
SQL-virtual-table-shaped query over search-shaped KV data -> signed webhook
```

Plus a second workflow whose shipping step fails, proving saga
compensation in reverse order (`pay.refund` before
`inventory.release`). Also exercised: operation audit interceptor,
CDC pub/sub log, webhook HMAC verification at the receiver, and an
operation exposed as a SQL table function (`search_docs` via
`registerDocsSQL`, compile-checked against `api.SQLRegistry`; the
integrator calls it with the SQL engine in bootstrap).

## Run

```sh
go run ./examples/operations_e2e
go test ./examples/operations_e2e/
```

Builds `examples/subprocess_plugin` to a temp dir (needs the Go
toolchain); set `VELOCITY_EXAMPLE_PLUGIN_BIN` to a prebuilt binary to
skip that. Expected final line: `operations_e2e: OK`.
