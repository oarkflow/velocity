// Command velocity-kv is the lightweight build profile: kernel +
// storage + kv only. It deliberately does NOT import
// internal/bootstrap, the BCL manifest stack, SQL, search, RESP, web,
// raft, or OpenTelemetry — `go list -deps ./cmd/velocity-kv` proves
// the exclusion (see docs/BUILD_PROFILES.md for measured sizes).
//
// Usage:
//
//	velocity-kv [-dir path | -mem] put <key> <value>
//	velocity-kv [-dir path | -mem] get <key>
//	velocity-kv [-dir path | -mem] del <key>
//	velocity-kv [-dir path | -mem] keys <prefix>
//	velocity-kv [-dir path | -mem]        interactive line REPL on stdin
//	velocity-kv help | version
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/kernel"
	"github.com/oarkflow/velocity/v2/plugins/kv"
	storagelsm "github.com/oarkflow/velocity/v2/plugins/storage-lsm"
	storagemem "github.com/oarkflow/velocity/v2/plugins/storage-mem"
)

const usageText = `velocity-kv — lightweight Velocity KV (kernel + storage + kv only)

Usage:
  velocity-kv [flags] put <key> <value>
  velocity-kv [flags] get <key>
  velocity-kv [flags] del <key>
  velocity-kv [flags] keys <prefix>
  velocity-kv [flags]              interactive REPL (put/get/del/keys/quit)
  velocity-kv help | version

Flags:
  -dir path   LSM data directory (default "./data/velocity-kv")
  -mem        in-memory storage instead of LSM
  -help, -h   this help, exit
  -version    print version, exit
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "help":
			fmt.Fprint(stdout, usageText)
			return 0
		case "version":
			fmt.Fprintf(stdout, "velocity-kv %s\n", kernel.Version)
			return 0
		}
	}
	fs := flag.NewFlagSet("velocity-kv", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "./data/velocity-kv", "")
	mem := fs.Bool("mem", false, "")
	var showHelp, showVersion bool
	fs.BoolVar(&showHelp, "help", false, "")
	fs.BoolVar(&showHelp, "h", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "v", false, "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "velocity-kv: %v\n\n%s", err, usageText)
		return 2
	}
	if showHelp {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if showVersion {
		fmt.Fprintf(stdout, "velocity-kv %s\n", kernel.Version)
		return 0
	}

	rest := fs.Args()
	command := ""
	if len(rest) > 0 {
		command = rest[0]
		switch command {
		case "put", "get", "del", "keys":
		default:
			fmt.Fprintf(stderr, "velocity-kv: unknown command %q\n\n%s", command, usageText)
			return 2
		}
	}

	svc, shutdown, err := bootKV(*dir, *mem)
	if err != nil {
		fmt.Fprintln(stderr, "velocity-kv:", err)
		return 1
	}
	defer shutdown()

	ctx := context.Background()
	if command == "" {
		return repl(ctx, svc, stdin, stdout, stderr)
	}
	if err := execCommand(ctx, svc, rest, stdout); err != nil {
		fmt.Fprintln(stderr, "velocity-kv:", err)
		return 1
	}
	return 0
}

// bootKV boots exactly two plugins: a storage backend and kv.
func bootKV(dir string, mem bool) (api.KVService, func(), error) {
	var storage api.Plugin
	storageName := "storage-lsm"
	storageConfig := map[string]any{"dir": dir, "always_sync": true}
	if mem {
		storage = storagemem.New()
		storageName = "storage-mem"
		storageConfig = nil
	} else {
		storage = storagelsm.New()
	}
	manifest := kernel.Manifest{Plugins: []kernel.PluginSpec{
		{Name: storageName, Enabled: true, Config: storageConfig},
		{Name: "kv", Enabled: true},
	}}
	k := kernel.New(manifest)
	ctx := context.Background()
	if err := k.Boot(ctx, []api.Plugin{storage, kv.New(storageName)}, manifest.Enabled()); err != nil {
		return nil, nil, fmt.Errorf("booting kv kernel: %w", err)
	}
	svc, ok := api.LookupAs[api.KVService](k.Registry(), "kv")
	if !ok {
		_ = k.Shutdown(ctx)
		return nil, nil, fmt.Errorf("kv service not registered after boot")
	}
	return svc, func() { _ = k.Shutdown(ctx) }, nil
}

func execCommand(ctx context.Context, svc api.KVService, args []string, stdout io.Writer) error {
	switch args[0] {
	case "put":
		if len(args) != 3 {
			return fmt.Errorf("usage: put <key> <value>")
		}
		if err := svc.Put(ctx, args[1], []byte(args[2])); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "OK")
	case "get":
		if len(args) != 2 {
			return fmt.Errorf("usage: get <key>")
		}
		value, found, err := svc.Get(ctx, args[1])
		if err != nil {
			return err
		}
		if !found {
			fmt.Fprintln(stdout, "(nil)")
			return nil
		}
		fmt.Fprintln(stdout, string(value))
	case "del":
		if len(args) != 2 {
			return fmt.Errorf("usage: del <key>")
		}
		if err := svc.Delete(ctx, args[1]); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "OK")
	case "keys":
		if len(args) != 2 {
			return fmt.Errorf("usage: keys <prefix>")
		}
		keys, err := svc.Keys(ctx, args[1]+"*")
		if err != nil {
			return err
		}
		sort.Strings(keys)
		for _, key := range keys {
			fmt.Fprintln(stdout, key)
		}
	}
	return nil
}

func repl(ctx context.Context, svc api.KVService, stdin io.Reader, stdout, stderr io.Writer) int {
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if line == "quit" || line == "exit" {
			return 0
		}
		fields := strings.Fields(line)
		// put value may contain spaces: split into at most 3 parts.
		if fields[0] == "put" {
			fields = strings.SplitN(line, " ", 3)
			for i := range fields {
				fields[i] = strings.TrimSpace(fields[i])
			}
		}
		if err := execCommand(ctx, svc, fields, stdout); err != nil {
			fmt.Fprintln(stderr, "velocity-kv:", err)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(stderr, "velocity-kv:", err)
		return 1
	}
	return 0
}
