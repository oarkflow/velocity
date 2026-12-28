package resp

import (
	"strings"
	"testing"
)

func TestSecurity_FrameLimits(t *testing.T) {
	for _, in := range []string{"*100000000\r\n", "*2\r\n$100000000\r\n", "*1\r\n$-5\r\n"} {
		r := NewReader(strings.NewReader(in))
		if _, err := r.ReadCommand(); err == nil {
			t.Fatalf("expected frame limit error for %q", in)
		}
	}
	if n := frameLen([]byte("*100000000\r\n")); n != 1 {
		t.Fatalf("frameLen huge array = %d, want 1 (malformed-complete sentinel)", n)
	}
}

func TestSecurity_LoopbackClassification(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:6380": true, "localhost:6380": true, "[::1]:6380": true,
		":6380": false, "0.0.0.0:6380": false, "192.168.1.5:6380": false,
		"nonexistent-host.invalid:6380": false,
	}
	for addr, want := range cases {
		if got := isLoopbackAddr(addr); got != want {
			t.Fatalf("isLoopbackAddr(%q)=%v want %v", addr, got, want)
		}
	}
}
