package resp

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/kernel"
)

func bootRespWithConfig(t *testing.T, cfg map[string]any) (*Plugin, *kernel.Kernel, error) {
	t.Helper()
	k := kernel.New(kernel.Manifest{Plugins: []kernel.PluginSpec{
		{Name: "kv", Enabled: true},
		{Name: "resp", Enabled: true, Config: cfg},
	}})
	rp := NewPlugin("kv")
	err := k.Boot(context.Background(), []api.Plugin{&fakeServicePlugin{name: "kv", svc: newMemKV()}, rp},
		map[string]bool{"kv": true, "resp": true})
	return rp, k, err
}

func TestSecurity_LiveNonLoopbackWithoutPasswordRefused(t *testing.T) {
	_, k, err := bootRespWithConfig(t, map[string]any{"addr": "0.0.0.0:0"})
	if err == nil {
		k.Shutdown(context.Background())
		t.Fatal("non-loopback RESP without password must refuse to start")
	}
}

func TestSecurity_LiveLoopbackPasswordAuth(t *testing.T) {
	rp, k, err := bootRespWithConfig(t, map[string]any{"addr": "127.0.0.1:0", "password": "s3cret-pass"})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Shutdown(context.Background())
	conn, err := net.DialTimeout("tcp", rp.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	send := func(cmd string) string {
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte(cmd)); err != nil {
			t.Fatal(err)
		}
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	if got := send("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n"); !strings.Contains(got, "NOAUTH") {
		t.Fatalf("unauth SET = %q, want NOAUTH", got)
	}
	if got := send("*2\r\n$4\r\nAUTH\r\n$10\r\nwrong-pass\r\n"); !strings.Contains(got, "WRONGPASS") {
		t.Fatalf("wrong AUTH = %q, want WRONGPASS", got)
	}
	if got := send("*5\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$10\r\nwrong-pass\r\n"); !strings.Contains(got, "WRONGPASS") {
		t.Fatalf("HELLO AUTH wrong pass = %q, want WRONGPASS", got)
	}
	if got := send("*2\r\n$4\r\nAUTH\r\n$11\r\ns3cret-pass\r\n"); !strings.Contains(got, "OK") {
		t.Fatalf("AUTH = %q, want OK", got)
	}
	if got := send("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n"); !strings.Contains(got, "OK") {
		t.Fatalf("authed SET = %q, want OK", got)
	}
}
