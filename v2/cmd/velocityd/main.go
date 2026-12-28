// Command velocityd is the Velocity v2 server entrypoint. It loads a
// BCL plugin manifest, boots the microkernel with the enabled plugins
// (descriptor-registry boot: built-ins register via internal/bootstrap,
// third-party plugins via blank imports in plugins.go), and runs until
// SIGINT/SIGTERM triggers a graceful shutdown.
//
// Argument discipline: help/version are side-effect free and exit 0;
// an unknown command/flag or stray positional argument prints usage
// to stderr and exits 2 — it never boots the server (previously
// `velocityd typo` booted the full daemon).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/oarkflow/velocity/v2/kernel"
	"github.com/oarkflow/velocity/v2/kernel/manifestbcl"
)

const usageText = `velocityd — Velocity v2 server

Usage:
  velocityd [flags]              boot the daemon
  velocityd validate [flags]     load + validate the manifest, print the plugin plan, exit
  velocityd list-plugins         list registered plugins, exit
  velocityd help                 this help, exit
  velocityd version              print version, exit

Flags:
  -manifest path          plugin manifest BCL file (default "config/velocityd.example.bcl")
  -watch-manifest         hot-reload the kernel when the manifest changes (SIGHUP too, on Unix)
  -watch-interval dur     manifest poll interval with -watch-manifest (default 2s)
  -shutdown-timeout dur   grace period for shutdown before forcing exit (default 15s)
  -allow-empty            permit booting with zero enabled plugins (default: refuse)
  -help, -h               this help, exit
  -version, -v            print version, exit
`

type options struct {
	manifestPath    string
	shutdownTimeout time.Duration
	watchManifest   bool
	watchInterval   time.Duration
	allowEmpty      bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main with injectable args/streams for tests. Exit codes:
// 0 ok (including help/version), 1 runtime failure, 2 usage error.
func run(args []string, stdout, stderr io.Writer) int {
	command := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "serve", "validate", "list-plugins":
			command = args[0]
			args = args[1:]
		case "help":
			fmt.Fprint(stdout, usageText)
			return 0
		case "version":
			fmt.Fprintf(stdout, "velocityd %s\n", kernel.Version)
			return 0
		default:
			fmt.Fprintf(stderr, "velocityd: unknown command %q\n\n%s", args[0], usageText)
			return 2
		}
	}

	fs := flag.NewFlagSet("velocityd", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts options
	var showHelp, showVersion bool
	fs.StringVar(&opts.manifestPath, "manifest", "config/velocityd.example.bcl", "")
	fs.DurationVar(&opts.shutdownTimeout, "shutdown-timeout", 15*time.Second, "")
	fs.BoolVar(&opts.watchManifest, "watch-manifest", false, "")
	fs.DurationVar(&opts.watchInterval, "watch-interval", 2*time.Second, "")
	fs.BoolVar(&opts.allowEmpty, "allow-empty", false, "")
	fs.BoolVar(&showHelp, "help", false, "")
	fs.BoolVar(&showHelp, "h", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "v", false, "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "velocityd: %v\n\n%s", err, usageText)
		return 2
	}
	if showHelp {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if showVersion {
		fmt.Fprintf(stdout, "velocityd %s\n", kernel.Version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "velocityd: unexpected argument(s): %s\n\n%s", strings.Join(fs.Args(), " "), usageText)
		return 2
	}
	if opts.shutdownTimeout <= 0 {
		fmt.Fprintln(stderr, "velocityd: -shutdown-timeout must be positive")
		return 2
	}
	if opts.watchInterval <= 0 {
		fmt.Fprintln(stderr, "velocityd: -watch-interval must be positive")
		return 2
	}

	switch command {
	case "list-plugins":
		for _, d := range kernel.RegisteredDescriptors() {
			aliases := ""
			if len(d.Aliases) > 0 {
				aliases = " (aliases: " + strings.Join(d.Aliases, ", ") + ")"
			}
			fmt.Fprintf(stdout, "%-16s %s%s\n", d.Name, d.Description, aliases)
		}
		return 0
	case "validate":
		if err := validate(opts, stdout); err != nil {
			fmt.Fprintln(stderr, "velocityd:", err)
			return 1
		}
		return 0
	default:
		if err := serve(opts); err != nil {
			fmt.Fprintln(stderr, "velocityd:", err)
			return 1
		}
		return 0
	}
}

// validate loads the manifest and checks it against the descriptor
// registry (unknown plugin names, zero enabled) without booting.
func validate(opts options, stdout io.Writer) error {
	manifest, err := manifestbcl.Load(opts.manifestPath)
	if err != nil {
		return err
	}
	registered := make(map[string]bool)
	alias := make(map[string]string)
	for _, d := range kernel.RegisteredDescriptors() {
		registered[d.Name] = true
		for _, a := range d.Aliases {
			alias[a] = d.Name
		}
	}
	var enabled []string
	for _, spec := range manifest.Plugins {
		canonical := spec.Name
		if c, ok := alias[spec.Name]; ok {
			canonical = c
		}
		if !registered[canonical] {
			return fmt.Errorf("manifest lists plugin %q, which is not registered in this binary", spec.Name)
		}
		if spec.Enabled {
			enabled = append(enabled, canonical)
		}
	}
	if len(enabled) == 0 && !opts.allowEmpty {
		return fmt.Errorf("manifest enables zero plugins (refusing; pass -allow-empty to permit)")
	}
	sort.Strings(enabled)
	fmt.Fprintf(stdout, "manifest %q OK: %d plugin(s) enabled: %s\n", opts.manifestPath, len(enabled), strings.Join(enabled, ", "))
	return nil
}

func serve(opts options) error {
	manifest, err := manifestbcl.Load(opts.manifestPath)
	if err != nil {
		return err
	}

	k := kernel.New(manifest, kernel.WithAllowEmpty(opts.allowEmpty))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := k.BootRegistered(ctx); err != nil {
		return fmt.Errorf("booting kernel: %w", err)
	}
	logHealth(k)

	watchDone := make(chan struct{})
	if opts.watchManifest {
		go func() {
			defer close(watchDone)
			manifestbcl.WatchWithSignal(ctx, opts.manifestPath, opts.watchInterval,
				func(newManifest kernel.Manifest) error {
					log.Println("velocityd: manifest change detected, reloading...")
					if err := k.ReloadRegistered(context.Background(), newManifest); err != nil {
						log.Println("velocityd: reload failed, previous configuration still running:", err)
						return err
					}
					log.Println("velocityd: reload applied successfully")
					logHealth(k)
					return nil
				},
				func(err error) {
					log.Println("velocityd: manifest watch:", err)
				})
		}()
		log.Printf("velocityd: watching %q for changes every %s (SIGHUP also triggers a reload on non-Windows)", opts.manifestPath, opts.watchInterval)
	} else {
		close(watchDone)
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	<-sig
	log.Println("velocityd: shutdown signal received, stopping plugins...")
	// A second signal forces exit instead of hanging on a stuck plugin.
	go func() {
		<-sig
		log.Println("velocityd: second signal, forcing exit")
		os.Exit(130)
	}()

	cancel() // stop the manifest watcher
	select {
	case <-watchDone:
	case <-time.After(2 * time.Second):
		log.Println("velocityd: manifest watcher did not stop promptly, continuing shutdown")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), opts.shutdownTimeout)
	defer shutdownCancel()
	if err := k.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutting down: %w", err)
	}
	log.Println("velocityd: stopped cleanly")
	return nil
}

func logHealth(k *kernel.Kernel) {
	h := k.Health()
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	log.Printf("velocityd: booted, %d plugin(s) running", len(h))
	for _, name := range names {
		health := h[name]
		log.Printf("velocityd:   %-16s %-8s %s", name, health.Status, health.Detail)
	}
}
