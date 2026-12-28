package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurity_MetricsNonLoopbackRefused(t *testing.T) {
	p := &Plugin{metricsToken: "s3cret-token"}
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	rec := httptest.NewRecorder()
	p.handleMetrics(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback /metrics = %d, want 401", rec.Code)
	}
	req2 := httptest.NewRequest("GET", "/metrics", nil)
	req2.RemoteAddr = "203.0.113.9:1234"
	req2.Header.Set("X-Metrics-Token", "s3cret-token")
	if !p.metricsAllowed(req2) {
		t.Fatal("valid metrics token should be allowed")
	}
	req3 := httptest.NewRequest("GET", "/metrics", nil)
	req3.RemoteAddr = "127.0.0.1:1234"
	if !p.metricsAllowed(req3) {
		t.Fatal("loopback should be allowed")
	}
}

func TestSecurity_WebLoopbackClassification(t *testing.T) {
	if isLoopbackAddr(":8090") || isLoopbackAddr("0.0.0.0:8090") {
		t.Fatal("all-interfaces must not classify as loopback")
	}
	if !isLoopbackAddr("127.0.0.1:8090") {
		t.Fatal("127.0.0.1 must classify as loopback")
	}
}

func TestSecurity_LiveNonLoopbackWithoutAuthRefusedAndLoopbackAuthWorks(t *testing.T) {
	// Non-loopback, no auth: Start must refuse (unauthenticated write impossible).
	reg := newFakeRegistry()
	reg.Provide("kv", newFakeKV())
	reg.Provide("object", newFakeObjectStore())
	k := &fakeKernel{reg: reg, cfg: &fakeConfig{data: map[string]any{"addr": "0.0.0.0:0"}}, log: noopLogger{t: t}}
	p := NewPlugin("", "", "")
	if err := p.Init(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err == nil {
		p.Stop(context.Background())
		t.Fatal("non-loopback web without auth must refuse to start")
	}
	// Loopback with auth: unauth write 401, authed write succeeds.
	reg2 := newFakeRegistry()
	reg2.Provide("kv", newFakeKV())
	reg2.Provide("object", newFakeObjectStore())
	reg2.Provide("auth.jwt", &fakeAuth{validToken: "good-token"})
	k2 := &fakeKernel{reg: reg2, cfg: &fakeConfig{data: map[string]any{"addr": "127.0.0.1:0"}}, log: noopLogger{t: t}}
	p2 := NewPlugin("", "", "")
	if err := p2.Init(context.Background(), k2); err != nil {
		t.Fatal(err)
	}
	if err := p2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer p2.Stop(context.Background())
	url := "http://" + p2.BoundAddr() + "/api/kv/livekey"
	resp, err := http.DefaultClient.Do(liveReq(t, "PUT", url, "v1", ""))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth loopback PUT = %d, want 401", resp.StatusCode)
	}
	resp, err = http.DefaultClient.Do(liveReq(t, "PUT", url, "v1", "good-token"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		t.Fatalf("authed loopback PUT = %d, want 2xx", resp.StatusCode)
	}
}

func liveReq(t *testing.T, method, url, body, token string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}
