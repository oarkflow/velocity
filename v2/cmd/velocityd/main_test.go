package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// help/version/typo/unknown args must never boot the server.
func TestRun_ArgDiscipline(t *testing.T) {
	cases := []struct {
		args     []string
		wantCode int
		wantOut  string
	}{
		{[]string{"help"}, 0, "Usage:"},
		{[]string{"--help"}, 0, "Usage:"},
		{[]string{"-h"}, 0, "Usage:"},
		{[]string{"version"}, 0, "velocityd "},
		{[]string{"--version"}, 0, "velocityd "},
		{[]string{"-v"}, 0, "velocityd "},
		{[]string{"typo"}, 2, "unknown command"},
		{[]string{"--bogus"}, 2, "Usage:"},
		{[]string{"-manifest", "x.bcl", "extra"}, 2, "unexpected argument"},
		{[]string{"-watch-interval", "0"}, 2, "must be positive"},
		{[]string{"-shutdown-timeout", "-1s"}, 2, "must be positive"},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, &stdout, &stderr)
		if code != tc.wantCode {
			t.Errorf("run(%v) exit=%d want %d (stderr=%q)", tc.args, code, tc.wantCode, stderr.String())
		}
		if !strings.Contains(stdout.String()+stderr.String(), tc.wantOut) {
			t.Errorf("run(%v) output missing %q: stdout=%q stderr=%q", tc.args, tc.wantOut, stdout.String(), stderr.String())
		}
	}
}

func TestRun_ValidateGarbageManifest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "garbage.bcl")
	if err := os.WriteFile(path, []byte("hello world !!!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate", "-manifest", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("garbage manifest validate exit=%d want 1 (stderr=%q)", code, stderr.String())
	}
	// Serving a garbage manifest fails fast, does not boot 0 plugins.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-manifest", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("garbage manifest serve exit=%d want 1 (stderr=%q)", code, stderr.String())
	}
}

func TestRun_ListPlugins(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"list-plugins"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list-plugins exit=%d stderr=%q", code, stderr.String())
	}
	for _, want := range []string{"kv", "web", "storage-lsm", "mfa"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("list-plugins missing %q:\n%s", want, stdout.String())
		}
	}
}
