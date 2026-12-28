// Package object implements the Velocity v2 "object" plugin: api.ObjectService
// built as a layer over whatever api.StorageBackend is registered under the
// service name "storage".
//
// Ported/adapted from v1's object_storage.go, object_lock.go, and
// storage_tiering.go (retention/legal-hold gating logic, lifecycle rule
// evaluation), rebuilt to go through api.StorageBackend instead of v1's
// direct SSTable access.
//
// Key layout (all keys are ASCII, "/"-delimited, stored via
// api.StorageBackend which is otherwise opaque to structure):
//
//	b/<bucket>/meta                          bucket marker: JSON bucketMeta
//	b/<bucket>/lc                            JSON []api.LifecycleRule
//	b/<bucket>/o/<key>/latest                JSON record — latest version's ObjectMeta + RetentionPolicy
//	b/<bucket>/o/<key>/v/<versionID>/meta    JSON record for one specific version
//	b/<bucket>/o/<key>/v/<versionID>/data    raw object bytes for one specific version
//
// ListObjects scans the "b/<bucket>/o/<prefix>" range and keeps only keys
// ending in "/latest" — every object has exactly one such key regardless
// of how many versions it has, so this yields one row per object without
// needing a separate index structure.
//
// Scope trim vs. v1 for this first pass (documented, not hidden): whole
// object bodies are still buffered in memory on ingest — a Reader is read
// fully via io.ReadAll before being split into blocks (see below) —
// true streaming multipart *ingest* belongs to a future web/S3-facing
// layer built on top of this interface. Deleting the "latest" version does
// not resurrect the previous version as the new latest; it simply removes
// that version's data+meta, matching a "delete-marker-free" simplification
// of S3 versioning semantics for v2's initial rework.
//
// Range reads: object bodies are split into fixed-size rangeBlockSize
// blocks at PutObject time (".../data/block/<n>"), so GetObjectRange only
// reads the blocks overlapping [start,end] instead of the whole object —
// a small range on a large object costs O(1) blocks, not O(size). GetObject
// (no range) still reads every block and concatenates them, since it needs
// the whole body regardless.
//
// Optional erasure-coded storage for large objects: if a plugin
// implementing api.ShardStore is registered under the service name
// "erasure" (see plugins/erasure) AND this plugin's own config enables
// use_erasure_for_large_objects, PutObject bodies at or above
// erasure_threshold_bytes are stored via ShardStore.StoreShards instead of
// plain blocks, giving them Reed-Solomon self-healing durability; reads go
// through ShardStore.ReadShards. This is opt-in and looked up as an
// OptionalDependencies() entry so boot order is deterministic when both
// plugins are enabled, matching the pattern the web plugin already uses
// for its optional auth/metrics dependencies. Trade-off: ShardStore has no
// partial-read API, so GetObjectRange on an erasure-stored object still
// reconstructs the full body before slicing the requested range — the
// O(1)-blocks optimization above applies only to the normal (non-erasure)
// path. ShardStore also has no Delete method, so DeleteObject on an
// erasure-stored version does not remove its shards — documented as a
// follow-up (the shards become unreferenced but are not actively cleaned
// up).
package object

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// ServiceName is the fixed Registry name this plugin provides its
// api.ObjectService under.
const ServiceName = "object"

var (
	ErrBucketNotFound = errors.New("object: bucket not found")
	ErrBucketNotEmpty = errors.New("object: bucket is not empty")
	ErrObjectNotFound = errors.New("object: object not found")
	ErrObjectLocked   = errors.New("object: object is under retention or legal hold and cannot be deleted")
	ErrBucketExists   = errors.New("object: bucket already exists")
	ErrInvalidRange   = errors.New("object: invalid byte range")
	ErrUploadNotFound = errors.New("object: multipart upload not found")
)

// rangeBlockSize is the fixed block size object bodies are split into at
// PutObject time, so GetObjectRange can read only the blocks overlapping
// the requested range instead of the whole object. 256KiB balances key
// count (fewer, larger blocks) against range-read waste (smaller blocks
// mean less over-read at the edges of a range).
const rangeBlockSize = 256 * 1024

type bucketMeta struct {
	CreatedAt time.Time `json:"created_at"`
}

// versionRecord is what's stored at both the "/latest" pointer key and
// each "/v/<versionID>/meta" key. StoredViaErasure marks that this
// version's body lives in the erasure ShardStore (keyed by its data key)
// instead of as plain blocks — see the package doc comment.
type versionRecord struct {
	Meta             api.ObjectMeta      `json:"meta"`
	Retention        api.RetentionPolicy `json:"retention"`
	StoredViaErasure bool                `json:"stored_via_erasure,omitempty"`
	// Compressed marks lifecycle-transitioned (archive-class) blocks:
	// each block is gzip-compressed after sealing layout was chosen, so
	// reads decompress per block. See applyLifecycle transition.
	Compressed bool `json:"compressed,omitempty"`
}

// Plugin implements api.Plugin and api.ObjectService.
type Plugin struct {
	storageDep string

	storage api.StorageBackend
	events  api.EventBus
	log     api.Logger

	// erasure is optional: nil unless a ShardStore is registered under
	// "erasure" AND useErasure is true (see Init). See the package doc
	// comment for the opt-in mechanism and its trade-offs.
	erasure          api.ShardStore
	useErasure       bool
	erasureThreshold int64

	// crypto is non-nil only when this plugin's "encrypt" config is true
	// AND a CryptoProvider is registered under "crypto" — see Init. When
	// nil, seal/unseal are no-ops. Object bodies are encrypted per-block
	// (see rangeBlockSize) rather than as one whole-object blob, so
	// GetObjectRange can still decrypt only the blocks it actually needs
	// instead of the entire object — see sealBlock/unsealBlock. Bodies
	// routed through the optional erasure ShardStore are sealed as one
	// whole blob instead (see sealWhole/unsealWhole), since ShardStore has
	// no partial-read API anyway (GetObjectRange already reconstructs the
	// full body for erasure-stored objects regardless of encryption).
	//
	// NOT encrypted: individual multipart parts written by UploadPart are
	// stored as plaintext while an upload is in progress — they're a
	// short-lived staging area deleted by cleanupMultipart once
	// CompleteMultipart reassembles and re-writes them through the normal
	// (sealed) PutObject path. Documented trade-off, not an oversight:
	// giving each part its own AAD scheme that doesn't yet know its final
	// block layout would add real complexity for a window that's deleted
	// within the same request in the common case.
	crypto api.CryptoProvider

	lifecycleInterval time.Duration
	stopCh            chan struct{}
	stopOnce          sync.Once
	startOnce         sync.Once
	wg                sync.WaitGroup
	// mu serializes read-modify-write operations (retention, delete,
	// bucket create/delete, conditional put, multipart complete) so
	// check-then-act sequences are atomic in-process.
	mu           sync.Mutex
	watchDropped atomic.Int64

	// tracer is non-nil only if a "tracing" service is registered — see
	// Init. When nil, every span-wrapping block below is a correctness
	// no-op (skipped entirely), so tracing adds zero behavior/overhead
	// unless a tracing plugin is actually enabled — same convention as
	// plugins/kv's Plugin.tracer.
	tracer api.TracingService
}

// New constructs the object plugin. storageDep names the storage plugin
// this one depends on for boot ordering (the service-lookup name is
// always the fixed "storage"); it defaults to "storage-lsm" when empty.
func New(storageDep string) *Plugin {
	if storageDep == "" {
		storageDep = "storage-lsm"
	}
	return &Plugin{storageDep: storageDep, lifecycleInterval: time.Minute, stopCh: make(chan struct{})}
}

func (p *Plugin) Name() string           { return "object" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return []string{p.storageDep} }

// OptionalDependencies lists "erasure" and "crypto": if either plugin is
// enabled in the manifest, the kernel Inits it before this one so the
// optional Registry.Lookup calls below are never a boot-order race — same
// pattern as the web plugin's optional auth/metrics dependencies.
func (p *Plugin) OptionalDependencies() []string { return []string{"erasure", "crypto", "tracing"} }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	p.storage = k.Registry().MustLookup("storage").(api.StorageBackend)
	p.events = k.Events()
	p.log = k.Logger()
	if d := k.Config().Scoped(p.Name()).Duration("lifecycle_interval", 0); d != 0 {
		if d < 0 {
			return fmt.Errorf("object: lifecycle_interval must be positive (got %s)", d)
		}
		p.lifecycleInterval = d
	}

	cfg := k.Config().Scoped(p.Name())
	p.useErasure = cfg.Bool("use_erasure_for_large_objects", false)
	p.erasureThreshold = int64(cfg.Int("erasure_threshold_bytes", 1<<20))
	if p.erasureThreshold <= 0 {
		return fmt.Errorf("object: erasure_threshold_bytes must be positive (got %d)", p.erasureThreshold)
	}
	if p.useErasure {
		// Loud failure, never silent fallback to plain storage when the
		// operator asked for erasure durability.
		svc, ok := k.Registry().Lookup("erasure")
		if !ok {
			return fmt.Errorf("object: use_erasure_for_large_objects is true but no \"erasure\" service is registered")
		}
		es, ok := svc.(api.ShardStore)
		if !ok {
			return fmt.Errorf("object: service registered under \"erasure\" does not implement api.ShardStore")
		}
		p.erasure = es
	}

	if cfg.Bool("encrypt", false) {
		svc, ok := k.Registry().Lookup("crypto")
		if !ok {
			return fmt.Errorf("object: config \"encrypt\" is true but no \"crypto\" service is registered — enable a crypto-* plugin, or set encrypt to false")
		}
		cp, ok := svc.(api.CryptoProvider)
		if !ok {
			return fmt.Errorf("object: service registered under \"crypto\" does not implement api.CryptoProvider")
		}
		p.crypto = cp
	}

	if svc, ok := k.Registry().Lookup("tracing"); ok {
		if tr, ok := svc.(api.TracingService); ok {
			p.tracer = tr
		}
	}

	return k.Registry().Provide(ServiceName, api.ObjectService(p))
}

func (p *Plugin) Start(ctx context.Context) error {
	p.startOnce.Do(func() {
		p.wg.Add(1)
		go p.lifecycleLoop(ctx)
	})
	return nil
}

func (p *Plugin) Stop(ctx context.Context) error {
	p.stopOnce.Do(func() { close(p.stopCh) })
	p.wg.Wait()
	return nil
}

func (p *Plugin) Health() api.Health {
	if p.storage == nil {
		return api.Health{Status: "down", Detail: "not initialized"}
	}
	return api.Health{Status: "ok"}
}

// escapeSeg makes bucket/key a single unambiguous storage segment:
// % and / are percent-escaped, so keys ending in /latest or containing
// /v/<id>/meta can never collide with internal records. Escaping is a
// per-byte homomorphism, so an escaped prefix still prefix-matches.
func escapeSeg(s string) string {
	r := strings.NewReplacer("%", "%25", "/", "%2F")
	return r.Replace(s)
}

func unescapeSeg(s string) string {
	r := strings.NewReplacer("%2F", "/", "%25", "%")
	return r.Replace(s)
}

func validateBucket(bucket string) error {
	if bucket == "" || strings.Contains(bucket, "/") || bucket == "." || bucket == ".." {
		return fmt.Errorf("object: invalid bucket name %q", bucket)
	}
	return nil
}

func validateKey(key string) error {
	if key == "" {
		return fmt.Errorf("object: key must not be empty")
	}
	return nil
}

// --- bucket ops ---

func bucketMetaKey(bucket string) string      { return "b/" + escapeSeg(bucket) + "/meta" }
func bucketLifecycleKey(bucket string) string { return "b/" + escapeSeg(bucket) + "/lc" }
func objectPrefix(bucket string) string       { return "b/" + escapeSeg(bucket) + "/o/" }
func objectLatestKey(bucket, key string) string {
	return objectPrefix(bucket) + escapeSeg(key) + "/latest"
}
func objectVersionMetaKey(bucket, key, versionID string) string {
	return objectPrefix(bucket) + escapeSeg(key) + "/v/" + versionID + "/meta"
}
func objectVersionDataKey(bucket, key, versionID string) string {
	return objectPrefix(bucket) + escapeSeg(key) + "/v/" + versionID + "/data"
}
func objectKeyPrefix(bucket, key string) string {
	return objectPrefix(bucket) + escapeSeg(key) + "/"
}

// blockKey addresses one fixed-size block of a version's body (see
// rangeBlockSize). n is zero-based.
func blockKey(bucket, key, versionID string, n int) string {
	return fmt.Sprintf("%s/block/%08d", objectVersionDataKey(bucket, key, versionID), n)
}

// blockCount returns how many rangeBlockSize blocks a body of the given
// size was split into (0 for an empty body).
func blockCount(size int64) int {
	if size <= 0 {
		return 0
	}
	return int((size + rangeBlockSize - 1) / rangeBlockSize)
}

// blockAAD binds a sealed block to its exact bucket/key/versionID/index,
// so a ciphertext can never be silently swapped for another block's.
func blockAAD(ctx context.Context, bucket, key, versionID string, n int) []byte {
	tenant, _ := api.TenantFromContext(ctx)
	return []byte(fmt.Sprintf("object-block:%d:%s|%d:%s|%d:%s|%d:%s|%d", len(tenant), tenant, len(bucket), bucket, len(key), key, len(versionID), versionID, n))
}

// sealBlock/unsealBlock encrypt/decrypt one fixed-size body block. No-ops
// when encryption isn't enabled (p.crypto == nil).
func (p *Plugin) sealBlock(ctx context.Context, bucket, key, versionID string, n int, data []byte) ([]byte, error) {
	if p.crypto == nil {
		return data, nil
	}
	sealed, err := p.crypto.Encrypt(ctx, data, blockAAD(ctx, bucket, key, versionID, n))
	if err != nil {
		return nil, fmt.Errorf("object: sealing block %d of %s/%s: %w", n, bucket, key, err)
	}
	return sealed, nil
}

func (p *Plugin) unsealBlock(ctx context.Context, bucket, key, versionID string, n int, data []byte) ([]byte, error) {
	if p.crypto == nil {
		return data, nil
	}
	plain, err := p.crypto.Decrypt(ctx, data, blockAAD(ctx, bucket, key, versionID, n))
	if err != nil {
		return nil, fmt.Errorf("object: unsealing block %d of %s/%s: %w", n, bucket, key, err)
	}
	return plain, nil
}

// wholeAAD binds a sealed whole-object blob (the erasure-coded storage
// path) to its exact bucket/key/versionID.
func wholeAAD(ctx context.Context, bucket, key, versionID string) []byte {
	tenant, _ := api.TenantFromContext(ctx)
	return []byte(fmt.Sprintf("object-erasure:%d:%s|%d:%s|%d:%s|%d:%s", len(tenant), tenant, len(bucket), bucket, len(key), key, len(versionID), versionID))
}

// sealWhole/unsealWhole encrypt/decrypt an entire object body as one blob
// — used only for the erasure-coded storage path, since ShardStore has no
// partial-read API to make per-block sealing worthwhile there. No-ops
// when encryption isn't enabled.
func (p *Plugin) sealWhole(ctx context.Context, bucket, key, versionID string, data []byte) ([]byte, error) {
	if p.crypto == nil {
		return data, nil
	}
	sealed, err := p.crypto.Encrypt(ctx, data, wholeAAD(ctx, bucket, key, versionID))
	if err != nil {
		return nil, fmt.Errorf("object: sealing %s/%s for erasure storage: %w", bucket, key, err)
	}
	return sealed, nil
}

func (p *Plugin) unsealWhole(ctx context.Context, bucket, key, versionID string, data []byte) ([]byte, error) {
	if p.crypto == nil {
		return data, nil
	}
	plain, err := p.crypto.Decrypt(ctx, data, wholeAAD(ctx, bucket, key, versionID))
	if err != nil {
		return nil, fmt.Errorf("object: unsealing %s/%s from erasure storage: %w", bucket, key, err)
	}
	return plain, nil
}

// splitBlocks slices data into rangeBlockSize-sized chunks (the last one
// possibly shorter). Returns nil for empty data.
func splitBlocks(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	blocks := make([][]byte, 0, blockCount(int64(len(data))))
	for i := 0; i < len(data); i += rangeBlockSize {
		end := i + rangeBlockSize
		if end > len(data) {
			end = len(data)
		}
		blocks = append(blocks, data[i:end])
	}
	return blocks
}

func (p *Plugin) CreateBucket(ctx context.Context, bucket string) error {
	if err := validateBucket(bucket); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok, err := p.storageFor(ctx).Get(ctx, []byte(bucketMetaKey(bucket)))
	if err != nil {
		return err
	}
	if ok {
		return ErrBucketExists
	}
	buf, err := json.Marshal(bucketMeta{CreatedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	return p.storageFor(ctx).Put(ctx, api.Entry{Key: []byte(bucketMetaKey(bucket)), Value: buf})
}

func (p *Plugin) DeleteBucket(ctx context.Context, bucket string) error {
	if err := validateBucket(bucket); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.requireBucket(ctx, bucket); err != nil {
		return err
	}
	// Any object/version/multipart key makes the bucket non-empty —
	// including non-latest versions and locked objects. Otherwise
	// delete meta + lifecycle + anything else under the bucket prefix,
	// so a recreated bucket inherits nothing.
	prefix := "b/" + escapeSeg(bucket) + "/"
	it, err := p.storageFor(ctx).Scan(ctx, []byte(prefix))
	if err != nil {
		return err
	}
	var ops []api.BatchOp
	for it.Next() {
		k := string(it.Key())
		if strings.Contains(k, "/o/") {
			it.Close()
			return ErrBucketNotEmpty
		}
		ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: append([]byte(nil), it.Key()...)}})
	}
	if err := it.Err(); err != nil {
		it.Close()
		return err
	}
	it.Close()
	if len(ops) == 0 {
		return nil
	}
	return p.storageFor(ctx).Batch(ctx, ops)
}

func (p *Plugin) requireBucket(ctx context.Context, bucket string) error {
	_, ok, err := p.storageFor(ctx).Get(ctx, []byte(bucketMetaKey(bucket)))
	if err != nil {
		return err
	}
	if !ok {
		return ErrBucketNotFound
	}
	return nil
}

// --- object ops ---

func newVersionID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("object: generate version id: %w", err)
	}
	return fmt.Sprintf("%020d-%s", time.Now().UnixNano(), hex.EncodeToString(b[:])), nil
}

func (p *Plugin) PutObject(ctx context.Context, bucket, key string, r io.Reader, meta api.ObjectMeta) (api.ObjectMeta, error) {
	return p.putObject(ctx, bucket, key, r, meta, api.PutObjectOptions{})
}

// PutObjectConditional implements api.ConditionalObjectService.
func (p *Plugin) PutObjectConditional(ctx context.Context, bucket, key string, r io.Reader, meta api.ObjectMeta, opts api.PutObjectOptions) (api.ObjectMeta, error) {
	return p.putObject(ctx, bucket, key, r, meta, opts)
}

func (p *Plugin) putObject(ctx context.Context, bucket, key string, r io.Reader, meta api.ObjectMeta, opts api.PutObjectOptions) (_ api.ObjectMeta, err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "object.PutObject")
		p.tracer.SetAttribute(ctx, "object.bucket", bucket)
		p.tracer.SetAttribute(ctx, "object.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	if err := validateBucket(bucket); err != nil {
		return api.ObjectMeta{}, err
	}
	if err := validateKey(key); err != nil {
		return api.ObjectMeta{}, err
	}
	if err := p.requireBucket(ctx, bucket); err != nil {
		return api.ObjectMeta{}, err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return api.ObjectMeta{}, err
	}

	// Conditional check + version install are atomic under mu.
	p.mu.Lock()
	defer p.mu.Unlock()
	if opts.IfNoneMatch == "*" || opts.IfMatchETag != "" {
		cur, err := p.getVersionRecord(ctx, bucket, key, "")
		if opts.IfNoneMatch == "*" && err == nil {
			return api.ObjectMeta{}, fmt.Errorf("object: precondition failed: %s/%s already exists (If-None-Match)", bucket, key)
		}
		if opts.IfMatchETag != "" && (err != nil || cur.Meta.ETag != opts.IfMatchETag) {
			return api.ObjectMeta{}, fmt.Errorf("object: precondition failed: ETag mismatch for %s/%s (If-Match)", bucket, key)
		}
	}

	sum := sha256.Sum256(data)
	meta.Bucket = bucket
	meta.Key = key
	vid, err := newVersionID()
	if err != nil {
		return api.ObjectMeta{}, err
	}
	meta.VersionID = vid
	meta.StorageClass = ""
	meta.Size = int64(len(data))
	meta.ETag = hex.EncodeToString(sum[:])
	meta.CreatedAt = time.Now().UTC()
	if meta.ContentType == "" {
		meta.ContentType = "application/octet-stream"
	}

	rec := versionRecord{Meta: meta}

	// Opt-in erasure-coded storage for large bodies (see package doc
	// comment). Falls back to normal block storage if disabled, no
	// ShardStore is registered, or the body is under the threshold.
	useErasureForThis := p.erasure != nil && p.useErasure && int64(len(data)) >= p.erasureThreshold
	dataKey := objectVersionDataKey(bucket, key, meta.VersionID)

	if useErasureForThis {
		sealed, err := p.sealWhole(ctx, bucket, key, meta.VersionID, data)
		if err != nil {
			return api.ObjectMeta{}, err
		}
		if err := p.erasure.StoreShards(ctx, dataKey, sealed); err != nil {
			return api.ObjectMeta{}, fmt.Errorf("object: erasure store: %w", err)
		}
		rec.StoredViaErasure = true
	}

	recBuf, err := json.Marshal(rec)
	if err != nil {
		return api.ObjectMeta{}, err
	}

	ops := []api.BatchOp{
		{Entry: api.Entry{Key: []byte(objectVersionMetaKey(bucket, key, meta.VersionID)), Value: recBuf}},
		{Entry: api.Entry{Key: []byte(objectLatestKey(bucket, key)), Value: recBuf}},
	}
	if !useErasureForThis {
		for i, blk := range splitBlocks(data) {
			sealed, err := p.sealBlock(ctx, bucket, key, meta.VersionID, i, blk)
			if err != nil {
				return api.ObjectMeta{}, err
			}
			ops = append(ops, api.BatchOp{Entry: api.Entry{Key: []byte(blockKey(bucket, key, meta.VersionID, i)), Value: sealed}})
		}
	}
	if err := p.storageFor(ctx).Batch(ctx, ops); err != nil {
		return api.ObjectMeta{}, err
	}

	p.publish(ctx, api.TopicObjectPut, map[string]any{"bucket": bucket, "key": key, "version_id": meta.VersionID, "size": meta.Size})
	return meta, nil
}

// readFullBody reconstructs a version's complete body and verifies it:
// block count/lengths, total size, and SHA-256 ETag. Corruption is an
// error, never a silently short body.
func (p *Plugin) readFullBody(ctx context.Context, bucket, key string, rec versionRecord) ([]byte, error) {
	var body []byte
	if rec.StoredViaErasure {
		if p.erasure == nil {
			return nil, errors.New("object: version was stored via erasure coding but no \"erasure\" service is registered in this boot")
		}
		data, err := p.erasure.ReadShards(ctx, objectVersionDataKey(bucket, key, rec.Meta.VersionID))
		if err != nil {
			return nil, err
		}
		plain, err := p.unsealWhole(ctx, bucket, key, rec.Meta.VersionID, data)
		if err != nil {
			return nil, err
		}
		body = plain
	} else {
		n := blockCount(rec.Meta.Size)
		body = make([]byte, 0, rec.Meta.Size)
		for i := 0; i < n; i++ {
			plain, err := p.readBlock(ctx, bucket, key, rec, i)
			if err != nil {
				return nil, err
			}
			body = append(body, plain...)
		}
	}
	if int64(len(body)) != rec.Meta.Size {
		return nil, fmt.Errorf("object: %s/%s version %s size mismatch: got %d bytes, meta says %d (corrupt)", bucket, key, rec.Meta.VersionID, len(body), rec.Meta.Size)
	}
	if rec.Meta.ETag != "" {
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != rec.Meta.ETag {
			return nil, fmt.Errorf("object: %s/%s version %s ETag/checksum mismatch (corrupt)", bucket, key, rec.Meta.VersionID)
		}
	}
	return body, nil
}

// readBlock fetches, unseals, decompresses (archive class), and
// length-verifies one block.
func (p *Plugin) readBlock(ctx context.Context, bucket, key string, rec versionRecord, i int) ([]byte, error) {
	blk, ok, err := p.storageFor(ctx).Get(ctx, []byte(blockKey(bucket, key, rec.Meta.VersionID, i)))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrObjectNotFound
	}
	plain, err := p.unsealBlock(ctx, bucket, key, rec.Meta.VersionID, i, blk)
	if err != nil {
		return nil, err
	}
	if rec.Compressed {
		gr, err := gzip.NewReader(bytes.NewReader(plain))
		if err != nil {
			return nil, fmt.Errorf("object: decompress block %d: %w", i, err)
		}
		plain, err = io.ReadAll(gr)
		if err != nil {
			return nil, fmt.Errorf("object: decompress block %d: %w", i, err)
		}
	}
	want := int64(rangeBlockSize)
	if rem := rec.Meta.Size - int64(i)*rangeBlockSize; rem < want {
		want = rem
	}
	if int64(len(plain)) != want {
		return nil, fmt.Errorf("object: block %d of %s/%s length %d, want %d (corrupt)", i, bucket, key, len(plain), want)
	}
	return plain, nil
}

func (p *Plugin) GetObject(ctx context.Context, bucket, key, versionID string) (_ io.ReadCloser, _ api.ObjectMeta, err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "object.GetObject")
		p.tracer.SetAttribute(ctx, "object.bucket", bucket)
		p.tracer.SetAttribute(ctx, "object.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	rec, err := p.getVersionRecord(ctx, bucket, key, versionID)
	if err != nil {
		return nil, api.ObjectMeta{}, err
	}
	data, err := p.readFullBody(ctx, bucket, key, rec)
	if err != nil {
		return nil, api.ObjectMeta{}, err
	}
	return io.NopCloser(bytes.NewReader(data)), rec.Meta, nil
}

func (p *Plugin) getVersionRecord(ctx context.Context, bucket, key, versionID string) (versionRecord, error) {
	lookupKey := objectLatestKey(bucket, key)
	if versionID != "" {
		lookupKey = objectVersionMetaKey(bucket, key, versionID)
	}
	buf, ok, err := p.storageFor(ctx).Get(ctx, []byte(lookupKey))
	if err != nil {
		return versionRecord{}, err
	}
	if !ok {
		return versionRecord{}, ErrObjectNotFound
	}
	var rec versionRecord
	if err := json.Unmarshal(buf, &rec); err != nil {
		return versionRecord{}, err
	}
	return rec, nil
}

// DeleteObject removes one version (versionID == "" acts on the current
// latest). A LockCompliance object still under RetainUntil or LegalHold
// can never be deleted, regardless of bypassGovernance. A LockGovernance
// object under those same conditions can only be deleted when
// bypassGovernance is true.
func (p *Plugin) DeleteObject(ctx context.Context, bucket, key, versionID string, bypassGovernance bool) (err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "object.DeleteObject")
		p.tracer.SetAttribute(ctx, "object.bucket", bucket)
		p.tracer.SetAttribute(ctx, "object.key", key)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}

	if err := validateBucket(bucket); err != nil {
		return err
	}
	if err := validateKey(key); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, err := p.getVersionRecord(ctx, bucket, key, versionID)
	if err != nil {
		return err
	}
	if locked(rec.Retention) {
		if rec.Retention.Mode == api.LockCompliance || !bypassGovernance {
			return ErrObjectLocked
		}
	}

	vID := rec.Meta.VersionID
	// Delete every key of this version (meta + all blocks), not just
	// meta: blocks must be reclaimed.
	verPrefix := objectPrefix(bucket) + escapeSeg(key) + "/v/" + vID + "/"
	it, err := p.storageFor(ctx).Scan(ctx, []byte(verPrefix))
	if err != nil {
		return err
	}
	var ops []api.BatchOp
	for it.Next() {
		ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: append([]byte(nil), it.Key()...)}})
	}
	if err := it.Err(); err != nil {
		it.Close()
		return err
	}
	it.Close()
	// Latest pointer: remove it if it points at the deleted version
	// (whether addressed as latest or by explicit versionID), so a
	// deleted latest is never still readable.
	if latest, err := p.getVersionRecord(ctx, bucket, key, ""); err == nil && latest.Meta.VersionID == vID {
		ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: []byte(objectLatestKey(bucket, key))}})
	}
	if rec.StoredViaErasure && p.erasure != nil {
		if deleter, ok := p.erasure.(api.ShardDeleter); ok {
			if err := deleter.DeleteShards(ctx, objectVersionDataKey(bucket, key, vID)); err != nil {
				return err
			}
		}
	}
	if len(ops) > 0 {
		if err := p.storageFor(ctx).Batch(ctx, ops); err != nil {
			return err
		}
	}
	p.publish(ctx, api.TopicObjectDelete, map[string]any{"bucket": bucket, "key": key, "version_id": vID})
	return nil
}

func locked(r api.RetentionPolicy) bool {
	if r.LegalHold {
		return true
	}
	return !r.RetainUntil.IsZero() && time.Now().Before(r.RetainUntil)
}

func (p *Plugin) ListObjects(ctx context.Context, bucket, prefix string) (_ []api.ObjectMeta, err error) {
	if p.tracer != nil {
		var end func()
		ctx, end = p.tracer.StartSpan(ctx, "object.ListObjects")
		p.tracer.SetAttribute(ctx, "object.bucket", bucket)
		p.tracer.SetAttribute(ctx, "object.prefix", prefix)
		defer func() {
			if err != nil {
				p.tracer.RecordError(ctx, err)
			}
			end()
		}()
	}
	page, _, err := p.ListObjectsPage(ctx, bucket, prefix, "", "", 0)
	if err != nil {
		return nil, err
	}
	return page.Objects, nil
}

// ListObjectsPage implements api.ObjectPager.
func (p *Plugin) ListObjectsPage(ctx context.Context, bucket, prefix, delimiter, startAfter string, maxKeys int) (api.ObjectListPage, []string, error) {
	if err := validateBucket(bucket); err != nil {
		return api.ObjectListPage{}, nil, err
	}
	if err := p.requireBucket(ctx, bucket); err != nil {
		return api.ObjectListPage{}, nil, err
	}
	scanPrefix := objectPrefix(bucket) + escapeSeg(prefix)
	it, err := p.storageFor(ctx).Scan(ctx, []byte(scanPrefix))
	if err != nil {
		return api.ObjectListPage{}, nil, err
	}
	defer it.Close()
	var all []api.ObjectMeta
	for it.Next() {
		if !bytes.HasSuffix(it.Key(), latestSuffixBytes) {
			continue
		}
		var rec versionRecord
		if err := json.Unmarshal(it.Value(), &rec); err != nil {
			return api.ObjectListPage{}, nil, fmt.Errorf("object: corrupt latest record at %s: %w", it.Key(), err)
		}
		if startAfter != "" && rec.Meta.Key <= startAfter {
			continue
		}
		all = append(all, rec.Meta)
	}
	if err := it.Err(); err != nil {
		return api.ObjectListPage{}, nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Key < all[j].Key })
	var common []string
	if delimiter != "" {
		seen := map[string]bool{}
		var filtered []api.ObjectMeta
		for _, m := range all {
			rest := strings.TrimPrefix(m.Key, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				cp := prefix + rest[:idx+len(delimiter)]
				if !seen[cp] {
					seen[cp] = true
					common = append(common, cp)
				}
				continue
			}
			filtered = append(filtered, m)
		}
		all = filtered
	}
	page := api.ObjectListPage{Objects: all}
	if maxKeys > 0 && len(all) > maxKeys {
		page.Objects = all[:maxKeys]
		page.NextToken = all[maxKeys-1].Key
	}
	return page, common, nil
}

// ListObjectVersions implements api.ObjectPager (all versions, newest
// first per key by CreatedAt).
func (p *Plugin) ListObjectVersions(ctx context.Context, bucket, prefix string) ([]api.ObjectMeta, error) {
	if err := validateBucket(bucket); err != nil {
		return nil, err
	}
	if err := p.requireBucket(ctx, bucket); err != nil {
		return nil, err
	}
	scanPrefix := objectPrefix(bucket) + escapeSeg(prefix)
	it, err := p.storageFor(ctx).Scan(ctx, []byte(scanPrefix))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var out []api.ObjectMeta
	for it.Next() {
		if !bytes.HasSuffix(it.Key(), []byte("/meta")) || bytes.Contains(it.Key(), []byte("/mp/")) {
			continue
		}
		var rec versionRecord
		if err := json.Unmarshal(it.Value(), &rec); err != nil {
			continue // not a version record (bucket meta lives elsewhere)
		}
		if rec.Meta.VersionID == "" || !strings.HasPrefix(rec.Meta.Key, prefix) {
			continue
		}
		out = append(out, rec.Meta)
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// objectLatestSuffix is the "/latest" terminator of objectLatestKey, kept
// as bytes so ListObjects can test it without string conversion.
var latestSuffixBytes = []byte("/latest")

func (p *Plugin) PutRetention(ctx context.Context, bucket, key string, policy api.RetentionPolicy) error {
	if policy.Mode != "" && policy.Mode != api.LockGovernance && policy.Mode != api.LockCompliance {
		return fmt.Errorf("object: invalid lock mode %q", policy.Mode)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, err := p.getVersionRecord(ctx, bucket, key, "")
	if err != nil {
		return err
	}
	cur := rec.Retention
	// COMPLIANCE retention cannot be stripped or shortened while active,
	// and a legal hold under compliance cannot be removed. This is the
	// S3 Object Lock rule; unknown modes were already rejected above
	// (previously they silently behaved as governance).
	if cur.Mode == api.LockCompliance && locked(cur) {
		if policy.Mode != api.LockCompliance {
			return ErrObjectLocked
		}
		if policy.RetainUntil.Before(cur.RetainUntil) {
			return ErrObjectLocked
		}
		if cur.LegalHold && !policy.LegalHold {
			return ErrObjectLocked
		}
	}
	rec.Retention = policy
	buf, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ops := []api.BatchOp{
		{Entry: api.Entry{Key: []byte(objectLatestKey(bucket, key)), Value: buf}},
		{Entry: api.Entry{Key: []byte(objectVersionMetaKey(bucket, key, rec.Meta.VersionID)), Value: buf}},
	}
	return p.storageFor(ctx).Batch(ctx, ops)
}

func (p *Plugin) SetLifecycle(ctx context.Context, bucket string, rules []api.LifecycleRule) error {
	for _, r := range rules {
		if r.ExpireAfter < 0 || r.TransitionAfter < 0 {
			return fmt.Errorf("object: lifecycle durations must not be negative")
		}
		if r.TransitionAfter > 0 && r.TransitionClass == "" {
			return fmt.Errorf("object: lifecycle transition requires a transition class")
		}
	}
	if err := p.requireBucket(ctx, bucket); err != nil {
		return err
	}
	buf, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	return p.storageFor(ctx).Put(ctx, api.Entry{Key: []byte(bucketLifecycleKey(bucket)), Value: buf})
}

// --- lifecycle scheduler ---

func (p *Plugin) lifecycleLoop(ctx context.Context) {
	defer p.wg.Done()
	ticker := time.NewTicker(p.lifecycleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.runLifecycleOnce(ctx)
		}
	}
}

func (p *Plugin) runLifecycleOnce(ctx context.Context) {
	it, err := p.storageFor(ctx).Scan(ctx, []byte("b/"))
	if err != nil {
		if p.log != nil {
			p.log.Error("object: lifecycle scan failed", "err", err)
		}
		return
	}
	buckets := map[string]bool{}
	for it.Next() {
		k := string(it.Key())
		if !strings.HasSuffix(k, "/lc") {
			continue
		}
		bucket := unescapeSeg(strings.TrimPrefix(strings.TrimSuffix(k, "/lc"), "b/"))
		buckets[bucket] = true
	}
	it.Close()

	for bucket := range buckets {
		p.applyLifecycle(ctx, bucket)
	}
}

func (p *Plugin) applyLifecycle(ctx context.Context, bucket string) {
	buf, ok, err := p.storageFor(ctx).Get(ctx, []byte(bucketLifecycleKey(bucket)))
	if err != nil || !ok {
		return
	}
	var rules []api.LifecycleRule
	if err := json.Unmarshal(buf, &rules); err != nil {
		return
	}
	if len(rules) == 0 {
		return
	}

	objs, err := p.ListObjects(ctx, bucket, "")
	if err != nil {
		return
	}
	now := time.Now()
	for _, o := range objs {
		for _, rule := range rules {
			if rule.Prefix != "" && !strings.HasPrefix(o.Key, rule.Prefix) {
				continue
			}
			if rule.ExpireAfter > 0 && now.Sub(o.CreatedAt) >= rule.ExpireAfter {
				// Expire every version, not just latest. DeleteObject
				// enforces retention/legal-hold per version.
				versions, err := p.ListObjectVersions(ctx, bucket, o.Key)
				if err == nil {
					for _, v := range versions {
						if v.Key != o.Key {
							continue
						}
						if err := p.DeleteObject(ctx, bucket, o.Key, v.VersionID, false); err != nil && p.log != nil {
							p.log.Warn("object: lifecycle expire skipped", "bucket", bucket, "key", o.Key, "version", v.VersionID, "err", err)
						}
					}
				}
				continue
			}
			if rule.TransitionAfter > 0 && rule.TransitionClass != "" && now.Sub(o.CreatedAt) >= rule.TransitionAfter {
				if err := p.transitionObject(ctx, bucket, o.Key, rule.TransitionClass); err != nil && p.log != nil {
					p.log.Warn("object: lifecycle transition failed", "bucket", bucket, "key", o.Key, "err", err)
				}
			}
		}
	}
}

// transitionObject really transitions the latest version to a storage
// class: archive-ish classes gzip-compress every block in place and set
// Compressed + StorageClass on the version record; other classes just
// relabel. Idempotent for an already-transitioned object.
func (p *Plugin) transitionObject(ctx context.Context, bucket, key, class string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, err := p.getVersionRecord(ctx, bucket, key, "")
	if err != nil {
		return err
	}
	if rec.Meta.StorageClass == class {
		return nil
	}
	archive := strings.Contains(strings.ToUpper(class), "ARCHIVE") ||
		strings.Contains(strings.ToUpper(class), "GLACIER") ||
		strings.Contains(strings.ToUpper(class), "COLD")
	var ops []api.BatchOp
	if archive && !rec.Compressed && !rec.StoredViaErasure {
		for i := 0; i < blockCount(rec.Meta.Size); i++ {
			plain, err := p.readBlock(ctx, bucket, key, rec, i)
			if err != nil {
				return err
			}
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			if _, err := gw.Write(plain); err != nil {
				return err
			}
			if err := gw.Close(); err != nil {
				return err
			}
			sealed, err := p.sealBlock(ctx, bucket, key, rec.Meta.VersionID, i, buf.Bytes())
			if err != nil {
				return err
			}
			ops = append(ops, api.BatchOp{Entry: api.Entry{Key: []byte(blockKey(bucket, key, rec.Meta.VersionID, i)), Value: sealed}})
		}
		rec.Compressed = true
	}
	rec.Meta.StorageClass = class
	buf, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ops = append(ops,
		api.BatchOp{Entry: api.Entry{Key: []byte(objectLatestKey(bucket, key)), Value: buf}},
		api.BatchOp{Entry: api.Entry{Key: []byte(objectVersionMetaKey(bucket, key, rec.Meta.VersionID)), Value: buf}},
	)
	return p.storageFor(ctx).Batch(ctx, ops)
}

// --- head / range / copy ---

func (p *Plugin) HeadObject(ctx context.Context, bucket, key, versionID string) (api.ObjectMeta, error) {
	rec, err := p.getVersionRecord(ctx, bucket, key, versionID)
	if err != nil {
		return api.ObjectMeta{}, err
	}
	return rec.Meta, nil
}

// GetObjectRange reads only the blocks overlapping [start,end] instead of
// the whole object (see the package doc comment) — for a small range on a
// large object this is O(1) blocks read, not O(size). start/end are
// inclusive; end == -1 means "to EOF". An out-of-range start returns
// ErrInvalidRange.
//
// Objects stored via erasure coding (rec.StoredViaErasure) don't get this
// optimization: ShardStore has no partial-read API, so the full body is
// reconstructed first and then sliced — documented trade-off, see the
// package doc comment.
func (p *Plugin) GetObjectRange(ctx context.Context, bucket, key, versionID string, start, end int64) (io.ReadCloser, api.ObjectMeta, error) {
	rec, err := p.getVersionRecord(ctx, bucket, key, versionID)
	if err != nil {
		return nil, api.ObjectMeta{}, err
	}
	size := rec.Meta.Size
	if end == -1 || end >= size {
		end = size - 1
	}
	if start < 0 || size == 0 || start > end {
		return nil, api.ObjectMeta{}, ErrInvalidRange
	}

	if rec.StoredViaErasure {
		data, err := p.readFullBody(ctx, bucket, key, rec)
		if err != nil {
			return nil, api.ObjectMeta{}, err
		}
		return io.NopCloser(bytes.NewReader(data[start : end+1])), rec.Meta, nil
	}

	firstBlock := int(start / rangeBlockSize)
	lastBlock := int(end / rangeBlockSize)
	firstBlockOffset := start % rangeBlockSize

	var buf bytes.Buffer
	for i := firstBlock; i <= lastBlock; i++ {
		plain, err := p.readBlock(ctx, bucket, key, rec, i)
		if err != nil {
			return nil, api.ObjectMeta{}, err
		}
		buf.Write(plain)
	}
	lo := firstBlockOffset
	hi := lo + (end - start + 1)
	out := buf.Bytes()
	if hi > int64(len(out)) {
		return nil, api.ObjectMeta{}, fmt.Errorf("object: range read short: got %d bytes (corrupt)", len(out))
	}
	return io.NopCloser(bytes.NewReader(out[lo:hi])), rec.Meta, nil
}

func (p *Plugin) CopyObject(ctx context.Context, srcBucket, srcKey, srcVersionID, dstBucket, dstKey string) (api.ObjectMeta, error) {
	body, meta, err := p.GetObject(ctx, srcBucket, srcKey, srcVersionID)
	if err != nil {
		return api.ObjectMeta{}, err
	}
	defer body.Close()
	return p.PutObject(ctx, dstBucket, dstKey, body, api.ObjectMeta{ContentType: meta.ContentType, Tags: meta.Tags})
}

// --- multipart upload ---

func multipartPrefix(bucket, key, uploadID string) string {
	return objectPrefix(bucket) + escapeSeg(key) + "/mp/" + uploadID + "/"
}
func multipartInitKey(bucket, key, uploadID string) string {
	return multipartPrefix(bucket, key, uploadID) + "init"
}
func multipartPartKey(bucket, key, uploadID string, partNumber int) string {
	return fmt.Sprintf("%spart/%05d", multipartPrefix(bucket, key, uploadID), partNumber)
}

type multipartInit struct {
	ContentType string    `json:"content_type"`
	CreatedAt   time.Time `json:"created_at"`
}

func (p *Plugin) InitiateMultipart(ctx context.Context, bucket, key string) (string, error) {
	if err := p.requireBucket(ctx, bucket); err != nil {
		return "", err
	}
	uploadID, err := newVersionID()
	if err != nil {
		return "", err
	}
	buf, err := json.Marshal(multipartInit{ContentType: "application/octet-stream", CreatedAt: time.Now().UTC()})
	if err != nil {
		return "", err
	}
	if err := p.storageFor(ctx).Put(ctx, api.Entry{Key: []byte(multipartInitKey(bucket, key, uploadID)), Value: buf}); err != nil {
		return "", err
	}
	return uploadID, nil
}

func (p *Plugin) requireMultipart(ctx context.Context, bucket, key, uploadID string) error {
	_, ok, err := p.storageFor(ctx).Get(ctx, []byte(multipartInitKey(bucket, key, uploadID)))
	if err != nil {
		return err
	}
	if !ok {
		return ErrUploadNotFound
	}
	return nil
}

func (p *Plugin) UploadPart(ctx context.Context, bucket, key, uploadID string, partNumber int, r io.Reader) (string, error) {
	if partNumber < 1 || partNumber > 10000 {
		return "", fmt.Errorf("object: part number %d out of range 1..10000", partNumber)
	}
	if err := p.requireMultipart(ctx, bucket, key, uploadID); err != nil {
		return "", err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	etag := hex.EncodeToString(sum[:])
	if err := p.storageFor(ctx).Put(ctx, api.Entry{Key: []byte(multipartPartKey(bucket, key, uploadID, partNumber)), Value: data}); err != nil {
		return "", err
	}
	return etag, nil
}

func (p *Plugin) CompleteMultipart(ctx context.Context, bucket, key, uploadID string, parts []api.PartInfo) (api.ObjectMeta, error) {
	if err := p.requireMultipart(ctx, bucket, key, uploadID); err != nil {
		return api.ObjectMeta{}, err
	}
	if len(parts) == 0 {
		return api.ObjectMeta{}, fmt.Errorf("object: complete multipart with no parts")
	}
	sorted := append([]api.PartInfo(nil), parts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].PartNumber < sorted[j].PartNumber })
	for i, part := range sorted {
		if part.PartNumber < 1 || part.PartNumber > 10000 {
			return api.ObjectMeta{}, fmt.Errorf("object: part number %d out of range 1..10000", part.PartNumber)
		}
		if i > 0 && sorted[i-1].PartNumber == part.PartNumber {
			return api.ObjectMeta{}, fmt.Errorf("object: duplicate part %d in complete multipart", part.PartNumber)
		}
	}

	var body bytes.Buffer
	for _, part := range sorted {
		data, ok, err := p.storageFor(ctx).Get(ctx, []byte(multipartPartKey(bucket, key, uploadID, part.PartNumber)))
		if err != nil {
			return api.ObjectMeta{}, err
		}
		if !ok {
			return api.ObjectMeta{}, fmt.Errorf("object: part %d not found for upload %s", part.PartNumber, uploadID)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != part.ETag {
			return api.ObjectMeta{}, fmt.Errorf("object: part %d ETag mismatch", part.PartNumber)
		}
		body.Write(data)
	}

	meta, err := p.PutObject(ctx, bucket, key, &body, api.ObjectMeta{})
	if err != nil {
		return api.ObjectMeta{}, err
	}
	if err := p.cleanupMultipart(ctx, bucket, key, uploadID); err != nil {
		return meta, fmt.Errorf("object: multipart cleanup after complete: %w", err)
	}
	return meta, nil
}

func (p *Plugin) AbortMultipart(ctx context.Context, bucket, key, uploadID string) error {
	if err := p.requireMultipart(ctx, bucket, key, uploadID); err != nil {
		return err
	}
	return p.cleanupMultipart(ctx, bucket, key, uploadID)
}

func (p *Plugin) cleanupMultipart(ctx context.Context, bucket, key, uploadID string) error {
	prefix := multipartPrefix(bucket, key, uploadID)
	it, err := p.storageFor(ctx).Scan(ctx, []byte(prefix))
	if err != nil {
		return err
	}
	defer it.Close()
	var ops []api.BatchOp
	for it.Next() {
		ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: append([]byte(nil), it.Key()...)}})
	}
	if err := it.Err(); err != nil {
		return err
	}
	if len(ops) > 0 {
		return p.storageFor(ctx).Batch(ctx, ops)
	}
	return nil
}

func (p *Plugin) publish(ctx context.Context, topic string, payload any) {
	if p.events == nil {
		return
	}
	if m, ok := payload.(map[string]any); ok {
		tenant, _ := api.TenantFromContext(ctx)
		m["tenant"] = tenant
	}
	p.events.Publish(ctx, api.Event{Topic: topic, Source: p.Name(), Payload: payload})
}

// objectWatchHandle implements api.WatchHandle for a single Watch
// subscription (see kv's identical pattern in plugins/kv/kv.go — kept as
// a separate unexported type here rather than shared, so object and kv
// stay independently portable).
type objectWatchHandle struct {
	closeOnce func()
}

func (h *objectWatchHandle) Close() { h.closeOnce() }

// Watch implements api.Watchable: it subscribes to this plugin's own
// TopicObjectPut/TopicObjectDelete publications and forwards only events
// whose "bucket/key" has the given prefix, as api.ChangeEvent, until ctx
// is cancelled or the returned WatchHandle is closed.
func (p *Plugin) Watch(ctx context.Context, prefix string) (<-chan api.ChangeEvent, api.WatchHandle, error) {
	if p.events == nil {
		return nil, nil, errors.New("object: no event bus available to watch")
	}
	watchTenant, _ := api.TenantFromContext(ctx)
	out := make(chan api.ChangeEvent, 16)
	var closeOnce sync.Once
	var mu sync.RWMutex
	closed := false

	deliver := func(ctx context.Context, ev api.Event) {
		m, _ := ev.Payload.(map[string]any)
		bucket, _ := m["bucket"].(string)
		key, _ := m["key"].(string)
		tenant, _ := m["tenant"].(string)
		if tenant != watchTenant {
			return
		}
		full := bucket + "/" + key
		if !strings.HasPrefix(full, prefix) {
			return
		}
		ce := api.ChangeEvent{Topic: ev.Topic, Key: full, Deleted: ev.Topic == api.TopicObjectDelete}
		mu.RLock()
		defer mu.RUnlock()
		if closed {
			return
		}
		select {
		case out <- ce:
		default:
			p.watchDropped.Add(1)
		}
	}

	putSub := p.events.Subscribe(api.TopicObjectPut, deliver)
	delSub := p.events.Subscribe(api.TopicObjectDelete, deliver)

	closeFn := func() {
		closeOnce.Do(func() {
			putSub.Unsubscribe()
			delSub.Unsubscribe()
			mu.Lock()
			closed = true
			close(out)
			mu.Unlock()
		})
	}

	go func() {
		<-ctx.Done()
		closeFn()
	}()

	return out, &objectWatchHandle{closeOnce: closeFn}, nil
}

var (
	_ api.Plugin                   = (*Plugin)(nil)
	_ api.ObjectService            = (*Plugin)(nil)
	_ api.Watchable                = (*Plugin)(nil)
	_ api.ConditionalObjectService = (*Plugin)(nil)
	_ api.ObjectPager              = (*Plugin)(nil)
)
