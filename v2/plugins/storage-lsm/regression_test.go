package lsm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionTornWALTailThenAckedWriteSurvives(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	e, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Put(ctx, api.Entry{Key: []byte("a"), Value: []byte("1")}); err != nil {
		t.Fatal(err)
	}
	simulateCrash(e)
	f, err := os.OpenFile(filepath.Join(dir, "wal.log"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0xFF, 0x01, 0x02, 0x03, 0x04}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	e, err = Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Put(ctx, api.Entry{Key: []byte("b"), Value: []byte("2")}); err != nil {
		t.Fatal(err)
	}
	simulateCrash(e)
	e, err = Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for k, want := range map[string]string{"a": "1", "b": "2"} {
		v, ok, err := e.Get(ctx, []byte(k))
		if err != nil || !ok || string(v) != want {
			t.Fatalf("%s=%q ok=%v err=%v", k, v, ok, err)
		}
	}
}

func TestRegressionTornBatchAppliesNone(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	e, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.Put(ctx, api.Entry{Key: []byte("keep"), Value: []byte("1")})
	if err := e.Batch(ctx, []api.BatchOp{
		{Entry: api.Entry{Key: []byte("x"), Value: []byte("1")}},
		{Entry: api.Entry{Key: []byte("y"), Value: []byte("2")}},
	}); err != nil {
		t.Fatal(err)
	}
	simulateCrash(e)
	wal := filepath.Join(dir, "wal.log")
	st, err := os.Stat(wal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(wal, st.Size()-3); err != nil {
		t.Fatal(err)
	} // tear commit record
	e, err = Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, ok, _ := e.Get(ctx, []byte("keep")); !ok {
		t.Fatal("keep lost")
	}
	for _, k := range []string{"x", "y"} {
		if _, ok, _ := e.Get(ctx, []byte(k)); ok {
			t.Fatalf("torn batch applied %s", k)
		}
	}
}

func TestRegressionDoubleOpenFailsAndValidation(t *testing.T) {
	dir := t.TempDir()
	e, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := Open(dir, true); err == nil {
		t.Fatal("double open succeeded")
	}
	if _, err := Open("", true); err == nil {
		t.Fatal("empty dir accepted")
	}
	ctx := context.Background()
	if err := e.Put(ctx, api.Entry{Key: []byte("k"), Value: []byte("v"), TTL: -time.Second}); err == nil {
		t.Fatal("negative TTL accepted")
	}
	if err := e.Put(ctx, api.Entry{Key: nil, Value: []byte("v")}); err == nil {
		t.Fatal("empty key accepted")
	}
	// caller slice aliasing
	val := []byte("abc")
	_ = e.Put(ctx, api.Entry{Key: []byte("alias"), Value: val})
	val[0] = 'z'
	got, _, _ := e.Get(ctx, []byte("alias"))
	if string(got) != "abc" {
		t.Fatalf("aliasing: %q", got)
	}
}
