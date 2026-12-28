package object

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestRegressionRetentionCannotBeStripped(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	_ = p.CreateBucket(ctx, "b")
	meta, err := p.PutObject(ctx, "b", "k", strings.NewReader("data"), api.ObjectMeta{})
	if err != nil {
		t.Fatal(err)
	}
	pol := api.RetentionPolicy{Mode: api.LockCompliance, RetainUntil: time.Now().Add(time.Hour), LegalHold: true}
	if err := p.PutRetention(ctx, "b", "k", pol); err != nil {
		t.Fatal(err)
	}
	if err := p.PutRetention(ctx, "b", "k", api.RetentionPolicy{}); err == nil {
		t.Fatal("compliance retention stripped")
	}
	if err := p.DeleteObject(ctx, "b", "k", meta.VersionID, true); err == nil {
		t.Fatal("locked version deleted")
	}
	if err := p.DeleteBucket(ctx, "b"); err == nil {
		t.Fatal("bucket with locked object deleted")
	}
	if err := p.PutRetention(ctx, "b", "k", api.RetentionPolicy{Mode: "BOGUS"}); err == nil {
		t.Fatal("bogus lock mode accepted")
	}
}

func TestRegressionDeleteBlocksLatestByVersionBucketCleanup(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	_ = p.CreateBucket(ctx, "b")
	big := strings.Repeat("x", 300000)
	meta, err := p.PutObject(ctx, "b", "k", strings.NewReader(big), api.ObjectMeta{})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.SetLifecycle(ctx, "b", []api.LifecycleRule{{ExpireAfter: time.Hour}})
	if err := p.DeleteObject(ctx, "b", "k", meta.VersionID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.GetObject(ctx, "b", "k", ""); err == nil {
		t.Fatal("deleted latest still readable")
	}
	it, _ := p.storage.Scan(ctx, []byte("b/b/o/"))
	n := 0
	for it.Next() {
		n++
	}
	it.Close()
	if n != 0 {
		t.Fatalf("%d object keys leaked after delete", n)
	}
	if err := p.DeleteBucket(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	_ = p.CreateBucket(ctx, "b")
	if _, ok, _ := p.storage.Get(ctx, []byte(bucketLifecycleKey("b"))); ok {
		t.Fatal("lifecycle inherited by recreated bucket")
	}
}

func TestRegressionPaginationConditionalTransition(t *testing.T) {
	ctx := context.Background()
	p := newTestPlugin()
	_ = p.CreateBucket(ctx, "b")
	for _, k := range []string{"a/1", "a/2", "c"} {
		_, _ = p.PutObject(ctx, "b", k, strings.NewReader("v"), api.ObjectMeta{})
	}
	page, common, err := p.ListObjectsPage(ctx, "b", "", "/", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(common) != 1 || common[0] != "a/" || len(page.Objects) != 1 {
		t.Fatalf("page=%+v common=%v", page, common)
	}
	page, _, err = p.ListObjectsPage(ctx, "b", "", "", "", 2)
	if err != nil || len(page.Objects) != 2 || page.NextToken == "" {
		t.Fatalf("page1=%+v %v", page, err)
	}
	page2, _, err := p.ListObjectsPage(ctx, "b", "", "", page.NextToken, 2)
	if err != nil || len(page2.Objects) != 1 {
		t.Fatalf("page2=%+v %v", page2, err)
	}
	if _, err := p.PutObjectConditional(ctx, "b", "c", strings.NewReader("x"), api.ObjectMeta{}, api.PutObjectOptions{IfNoneMatch: "*"}); err == nil {
		t.Fatal("If-None-Match create over existing accepted")
	}
	meta, _ := p.HeadObject(ctx, "b", "c", "")
	if _, err := p.PutObjectConditional(ctx, "b", "c", strings.NewReader("y"), api.ObjectMeta{}, api.PutObjectOptions{IfMatchETag: "wrong"}); err == nil {
		t.Fatal("If-Match wrong ETag accepted")
	}
	if _, err := p.PutObjectConditional(ctx, "b", "c", strings.NewReader("y"), api.ObjectMeta{}, api.PutObjectOptions{IfMatchETag: meta.ETag}); err != nil {
		t.Fatalf("If-Match correct ETag rejected: %v", err)
	}
	// Lifecycle transition to archive class keeps body readable.
	_ = p.SetLifecycle(ctx, "b", []api.LifecycleRule{{TransitionAfter: time.Nanosecond, TransitionClass: "ARCHIVE"}})
	time.Sleep(2 * time.Millisecond)
	p.applyLifecycle(ctx, "b")
	head, err := p.HeadObject(ctx, "b", "c", "")
	if err != nil {
		t.Fatal(err)
	}
	if head.StorageClass != "ARCHIVE" {
		t.Fatalf("storage class=%q", head.StorageClass)
	}
	rc, _, err := p.GetObject(ctx, "b", "c", "")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	n, _ := rc.Read(buf)
	rc.Close()
	if string(buf[:n]) != "y" {
		t.Fatalf("body after transition=%q", buf[:n])
	}
}
