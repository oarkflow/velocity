package document

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionNumericObjectKeys(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	must(t, p.SetJSON(ctx, "d", json.RawMessage(`{"123":"a","01":"b","arr":[10,20]}`)))
	for path, want := range map[string]string{"123": "a", "01": "b"} {
		v, ok, err := p.Get(ctx, "d", path)
		if err != nil || !ok || v != want {
			t.Fatalf("Get %s=%v ok=%v err=%v", path, v, ok, err)
		}
	}
	must(t, p.Set(ctx, "d", "456", "c"))
	if v, ok, _ := p.Get(ctx, "d", "456"); !ok || v != "c" {
		t.Fatalf("numeric set=%v %v", v, ok)
	}
	if v, ok, _ := p.Get(ctx, "d", "arr.1"); !ok || fmt.Sprint(v) != "20" {
		t.Fatalf("arr.1=%v %v", v, ok)
	}
	must(t, p.Delete(ctx, "d", "123"))
	if _, ok, _ := p.Get(ctx, "d", "123"); ok {
		t.Fatal("numeric key not deleted")
	}
}

func TestRegressionConcurrentFieldSetsAndQueryIndexTenant(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = p.Set(ctx, "doc", fmt.Sprintf("f%d", i), i)
		}(i)
	}
	wg.Wait()
	for i := 0; i < 32; i++ {
		if _, ok, _ := p.Get(ctx, "doc", fmt.Sprintf("f%d", i)); !ok {
			t.Fatalf("lost field f%d", i)
		}
	}
	must(t, p.CreateIndex(ctx, "city"))
	must(t, p.SetJSON(ctx, "u1", json.RawMessage(`{"city":"ktm"}`)))
	must(t, p.SetJSON(ctx, "u2", json.RawMessage(`{"city":"pkr"}`)))
	keys, err := p.Query(ctx, "city", "ktm")
	if err != nil || len(keys) != 1 || keys[0] != "u1" {
		t.Fatalf("query=%v %v", keys, err)
	}
	must(t, p.Set(ctx, "u2", "city", "ktm"))
	keys, _ = p.Query(ctx, "city", "ktm")
	if len(keys) != 2 {
		t.Fatalf("query after update=%v", keys)
	}
	ctxA := api.WithTenant(ctx, "alice")
	must(t, p.SetJSON(ctxA, "u1", json.RawMessage(`{"city":"secret"}`)))
	if v, ok, _ := p.Get(ctx, "u1", "city"); !ok || v != "ktm" {
		t.Fatalf("tenant leak global=%v", v)
	}
	must(t, p.DeleteDocument(ctx, "u1"))
	keys, _ = p.Query(ctx, "city", "ktm")
	if len(keys) != 1 {
		t.Fatalf("query after delete=%v", keys)
	}
}
