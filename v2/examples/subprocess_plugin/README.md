# subprocess_plugin

Example external Velocity plugin program speaking the subprocess
framed-JSON-RPC protocol (4-byte big-endian length + JSON on
stdin/stdout, versioned `hello`/`hello_ack` handshake, capability
declaration). Stdlib only — any language can implement this protocol.

Operations: `echo`, `add`, `fail`, `sleep`.

## Build / check

```sh
go build -o /tmp/example-echo ./examples/subprocess_plugin
```

It is exercised end-to-end by `plugins/subprocess` tests, the
conformance kit test, and `examples/operations_e2e` (which builds it
to a temp dir itself). Running it directly just waits for frames on
stdin; Ctrl-C / close stdin to exit.
