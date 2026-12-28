# Kernel registration and reload

Run from the `v2` module:

```sh
go run ./examples/kernel_reload
```

This small embedding example uses a local plugin descriptor and factory to
show the v2.1 kernel path without a central plugin list. The descriptor
declares the plugin API version, provided service, strict config schema, and
factory. The plugin reads only its own config block and provides a typed
service.

The example then changes the configured message with `ReloadRegistered`.
The kernel builds a fresh candidate from the factory and switches the
affected plugin. A reload containing an unknown config key is rejected
before it replaces the currently running instance; the final lookup prints
the unchanged message.
