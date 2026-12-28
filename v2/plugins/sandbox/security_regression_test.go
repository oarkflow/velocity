package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecurity_BasenameEscapeRefused(t *testing.T) {
	evilDir := t.TempDir()
	evil := filepath.Join(evilDir, "echo")
	if err := os.WriteFile(evil, []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	allowed, err := resolveCommandPath("echo")
	if err != nil {
		t.Skipf("echo not resolvable: %v", err)
	}
	resolvedEvil, err := resolveCommandPath(evil)
	if err != nil {
		t.Fatal(err)
	}
	if resolvedEvil == allowed {
		t.Fatalf("basename escape: %q resolved to allowlisted %q", evil, allowed)
	}
}
