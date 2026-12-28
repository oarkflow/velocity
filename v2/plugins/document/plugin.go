// Package document implements the Velocity v2 "document" plugin:
// api.DocumentService, storing one JSON blob per key in a looked-up
// api.StorageBackend and supporting dot-notation Get/Set/Delete against a
// single field within that blob (e.g. "user.address.city", or "tags.0"
// for an array index) without the caller loading/mutating/re-saving the
// whole document by hand.
//
// Numeric values: documents are decoded with json.Decoder.UseNumber(), so
// numbers round-trip as json.Number (a string-backed type with
// Int64()/Float64()/String() accessors) instead of Go's default
// json.Unmarshal behavior of decoding every JSON number as float64. This
// avoids silently losing precision on large integers (a float64 cannot
// exactly represent every int64) and preserves the number's original
// textual form on write-back. Callers that want a plain float64 or int64
// can call the appropriate method on the returned json.Number.
package document

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/oarkflow/velocity/v2/api"
)

// ServiceName is the fixed Registry name this plugin provides its
// api.DocumentService under.
const ServiceName = "document"

// ErrTypeMismatch is returned (wrapped) by Get when a dot-notation path
// continues past a segment whose actual JSON type can't be navigated the
// way the next segment requires (e.g. the path expects an object but the
// stored value at that point is a string, or expects an array but finds
// an object). This is distinct from "not found": a missing key or an
// out-of-range/negative array index returns (nil, false, nil) with no
// error, since that's the normal shape of "nothing is there yet" — but a
// present value of the wrong kind is a real caller bug in the path it
// asked for, so it's surfaced as an error instead of silently returning
// not-found. Navigating through an explicit JSON null is treated as
// not-found (not a type mismatch), since null commonly means "not set
// yet" in practice.
var ErrTypeMismatch = errors.New("document: path segment type mismatch")

// ErrEmptyPath is returned by Set/Delete, which require a non-empty
// dot-notation path (use SetJSON to replace/create a whole document).
var ErrEmptyPath = errors.New("document: path must not be empty")

// Plugin implements api.Plugin and api.DocumentService.
type Plugin struct {
	storageDep string
	storage    api.StorageBackend
	// mu serializes load-mutate-save so concurrent field Sets on the
	// same document don't lose each other's updates.
	mu sync.Mutex
}

// NewPlugin constructs the document plugin. storageDep names the storage
// plugin this one depends on for boot ordering (NOT the service-lookup
// name, which is always the fixed "storage"); it defaults to
// "storage-lsm" when empty.
func NewPlugin(storageDep string) *Plugin {
	if storageDep == "" {
		storageDep = "storage-lsm"
	}
	return &Plugin{storageDep: storageDep}
}

func (p *Plugin) Name() string           { return "document" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return []string{p.storageDep} }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	svc, ok := k.Registry().Lookup("storage")
	if !ok {
		return errors.New("document: no \"storage\" service registered")
	}
	backend, ok := svc.(api.StorageBackend)
	if !ok {
		return errors.New("document: \"storage\" service does not implement api.StorageBackend")
	}
	p.storage = backend
	return k.Registry().Provide(ServiceName, api.DocumentService(p))
}

func (p *Plugin) Start(ctx context.Context) error { return nil }
func (p *Plugin) Stop(ctx context.Context) error  { return nil }
func (p *Plugin) Health() api.Health {
	if p.storage == nil {
		return api.Health{Status: "down", Detail: "not initialized"}
	}
	return api.Health{Status: "ok"}
}

var (
	_ api.Plugin               = (*Plugin)(nil)
	_ api.DocumentService      = (*Plugin)(nil)
	_ api.DocumentQueryService = (*Plugin)(nil)
)

// storageKey namespaces document blobs within the shared StorageBackend
// keyspace so they can't collide with keys any other plugin (kv, object,
// ...) writes there.
func tenantPrefix(ctx context.Context) string {
	if tenant, ok := api.TenantFromContext(ctx); ok && tenant != "" {
		return "tenant/" + tenant + "/"
	}
	return ""
}

func storageKey(ctx context.Context, key string) []byte {
	return []byte(tenantPrefix(ctx) + "document/" + key)
}

func escapeSeg(s string) string {
	return strings.NewReplacer("%", "%25", "/", "%2F").Replace(s)
}

func unescapeSeg(s string) string {
	return strings.NewReplacer("%2F", "/", "%25", "%").Replace(s)
}

// SetJSON replaces the entire document at key.
func (p *Plugin) SetJSON(ctx context.Context, key string, doc json.RawMessage) error {
	if key == "" {
		return errors.New("document: key must not be empty")
	}
	if !json.Valid(doc) {
		return errors.New("document: doc is not valid JSON")
	}
	parsed, err := decodeDoc(doc)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	old, oldOK, err := p.loadDoc(ctx, key)
	if err != nil {
		return err
	}
	cp := make([]byte, len(doc))
	copy(cp, doc)
	return p.writeDoc(ctx, key, old, oldOK, parsed, true, cp)
}

// GetJSON returns the entire document at key.
func (p *Plugin) GetJSON(ctx context.Context, key string) (json.RawMessage, bool, error) {
	if key == "" {
		return nil, false, errors.New("document: key must not be empty")
	}
	v, ok, err := p.storage.Get(ctx, storageKey(ctx, key))
	if err != nil || !ok {
		return nil, ok, err
	}
	return json.RawMessage(v), true, nil
}

func decodeDoc(v []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	// Trailing garbage after the first JSON value is corruption, not
	// something to silently drop on the next save.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("document: trailing data after JSON value")
		}
		return nil, fmt.Errorf("document: trailing data after JSON value: %w", err)
	}
	return doc, nil
}

func (p *Plugin) loadDoc(ctx context.Context, key string) (any, bool, error) {
	v, ok, err := p.storage.Get(ctx, storageKey(ctx, key))
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	doc, err := decodeDoc(v)
	if err != nil {
		return nil, false, fmt.Errorf("document: stored value for %q is not valid JSON: %w", key, err)
	}
	return doc, true, nil
}

// writeDoc persists newDoc (or deletes when newOK=false) and maintains
// registered secondary indexes in the same storage Batch. Caller holds mu.
func (p *Plugin) writeDoc(ctx context.Context, key string, old any, oldOK bool, newDoc any, newOK bool, raw []byte) error {
	var ops []api.BatchOp
	if newOK {
		if raw == nil {
			b, err := json.Marshal(newDoc)
			if err != nil {
				return fmt.Errorf("document: marshal: %w", err)
			}
			raw = b
		}
		ops = append(ops, api.BatchOp{Entry: api.Entry{Key: storageKey(ctx, key), Value: raw}})
	} else {
		ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: storageKey(ctx, key)}})
	}
	indexes, err := p.indexPaths(ctx)
	if err != nil {
		return err
	}
	for _, path := range indexes {
		segs := splitPath(path)
		if oldOK {
			if v, ok, err := navigate(old, segs); err == nil && ok {
				ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: []byte(indexEntryKey(ctx, path, v, key))}})
			}
		}
		if newOK {
			if v, ok, err := navigate(newDoc, segs); err == nil && ok {
				ops = append(ops, api.BatchOp{Entry: api.Entry{Key: []byte(indexEntryKey(ctx, path, v, key)), Value: []byte{1}}})
			}
		}
	}
	return p.storage.Batch(ctx, ops)
}

func (p *Plugin) indexPaths(ctx context.Context) ([]string, error) {
	prefix := tenantPrefix(ctx) + "document-idxdef/"
	it, err := p.storage.Scan(ctx, []byte(prefix))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var out []string
	for it.Next() {
		out = append(out, unescapeSeg(strings.TrimPrefix(string(it.Key()), prefix)))
	}
	return out, it.Err()
}

func indexEntryKey(ctx context.Context, path string, value any, docKey string) string {
	return tenantPrefix(ctx) + "document-idx/" + escapeSeg(path) + "/" + escapeSeg(encodeValue(value)) + "/" + escapeSeg(docKey)
}

// encodeValue is a type-distinguishing canonical encoding for equality.
func encodeValue(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case string:
		return "s:" + t
	case bool:
		if t {
			return "b:true"
		}
		return "b:false"
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return "n:" + strconv.FormatInt(i, 10)
		}
		if f, err := t.Float64(); err == nil {
			return "n:" + strconv.FormatFloat(f, 'g', -1, 64)
		}
		return "n:" + t.String()
	case float64:
		return "n:" + strconv.FormatFloat(t, 'g', -1, 64)
	case float32:
		return "n:" + strconv.FormatFloat(float64(t), 'g', -1, 64)
	case int:
		return "n:" + strconv.Itoa(t)
	case int64:
		return "n:" + strconv.FormatInt(t, 10)
	default:
		b, _ := json.Marshal(v)
		return "j:" + string(b)
	}
}

// CreateIndex registers path for maintained equality indexing and
// backfills existing documents.
func (p *Plugin) CreateIndex(ctx context.Context, path string) error {
	if path == "" {
		return ErrEmptyPath
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ops := []api.BatchOp{{Entry: api.Entry{Key: []byte(tenantPrefix(ctx) + "document-idxdef/" + escapeSeg(path)), Value: []byte{1}}}}
	docs, err := p.allDocs(ctx)
	if err != nil {
		return err
	}
	for key, doc := range docs {
		if v, ok, err := navigate(doc, splitPath(path)); err == nil && ok {
			ops = append(ops, api.BatchOp{Entry: api.Entry{Key: []byte(indexEntryKey(ctx, path, v, key)), Value: []byte{1}}})
		}
	}
	return p.storage.Batch(ctx, ops)
}

func (p *Plugin) allDocs(ctx context.Context) (map[string]any, error) {
	prefix := tenantPrefix(ctx) + "document/"
	it, err := p.storage.Scan(ctx, []byte(prefix))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	out := map[string]any{}
	for it.Next() {
		doc, err := decodeDoc(it.Value())
		if err != nil {
			continue
		}
		out[strings.TrimPrefix(string(it.Key()), prefix)] = doc
	}
	return out, it.Err()
}

// Query returns keys whose value at path equals value (index if present,
// else scan), sorted.
func (p *Plugin) Query(ctx context.Context, path string, value any) ([]string, error) {
	if path == "" {
		return nil, ErrEmptyPath
	}
	indexes, err := p.indexPaths(ctx)
	if err != nil {
		return nil, err
	}
	for _, ip := range indexes {
		if ip == path {
			prefix := tenantPrefix(ctx) + "document-idx/" + escapeSeg(path) + "/" + escapeSeg(encodeValue(value)) + "/"
			it, err := p.storage.Scan(ctx, []byte(prefix))
			if err != nil {
				return nil, err
			}
			defer it.Close()
			var out []string
			for it.Next() {
				out = append(out, unescapeSeg(strings.TrimPrefix(string(it.Key()), prefix)))
			}
			if err := it.Err(); err != nil {
				return nil, err
			}
			sort.Strings(out)
			return out, nil
		}
	}
	docs, err := p.allDocs(ctx)
	if err != nil {
		return nil, err
	}
	want := encodeValue(value)
	var out []string
	for key, doc := range docs {
		if v, ok, err := navigate(doc, splitPath(path)); err == nil && ok && encodeValue(v) == want {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out, nil
}

// DeleteDocument removes the whole document and its index entries.
func (p *Plugin) DeleteDocument(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("document: key must not be empty")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	old, oldOK, err := p.loadDoc(ctx, key)
	if err != nil {
		return err
	}
	if !oldOK {
		return nil
	}
	return p.writeDoc(ctx, key, old, true, nil, false, nil)
}

// splitPath turns "user.address.city" into ["user","address","city"].
func splitPath(path string) []string {
	if path == "" {
		return nil
	}
	return strings.Split(path, ".")
}

// parseIndexSegment reports whether seg parses as an integer (positive or
// negative) — i.e. whether it should be treated as an array index rather
// than an object key. A negative or out-of-range index is still "looks
// like an index" (so a wrong-type check against a non-array still fires
// correctly); bounds are checked separately by each caller.
func parseIndexSegment(seg string) (idx int, looksLikeIndex bool) {
	n, err := strconv.Atoi(seg)
	if err != nil || strconv.Itoa(n) != seg {
		return 0, false
	}
	return n, true
}

// Get resolves path within the document at key. See ErrTypeMismatch's
// doc comment for the not-found-vs-error distinction.
func (p *Plugin) Get(ctx context.Context, key, path string) (any, bool, error) {
	if key == "" {
		return nil, false, errors.New("document: key must not be empty")
	}
	doc, ok, err := p.loadDoc(ctx, key)
	if err != nil || !ok {
		return nil, false, err
	}
	if path == "" {
		return doc, true, nil
	}
	return navigate(doc, splitPath(path))
}

func navigate(doc any, segs []string) (any, bool, error) {
	cur := doc
	for i, seg := range segs {
		if cur == nil {
			return nil, false, nil
		}
		switch c := cur.(type) {
		case map[string]any:
			// Object keys may be numeric ("123", "01"): container type
			// decides, not segment shape.
			v, exists := c[seg]
			if !exists {
				return nil, false, nil
			}
			cur = v
		case []any:
			idx, isIdx := parseIndexSegment(seg)
			if !isIdx {
				return nil, false, fmt.Errorf("%w: expected array index at %q, got segment %q", ErrTypeMismatch, strings.Join(segs[:i], "."), seg)
			}
			if idx < 0 || idx >= len(c) {
				return nil, false, nil
			}
			cur = c[idx]
		default:
			return nil, false, fmt.Errorf("%w: cannot navigate into %T at %q", ErrTypeMismatch, cur, strings.Join(segs[:i], "."))
		}
	}
	return cur, true, nil
}

// Set writes value at path within the document at key, creating
// intermediate objects (never arrays — see api.DocumentService's doc
// comment) as needed. If the document at key doesn't exist yet, Set
// creates one starting from an empty object.
func (p *Plugin) Set(ctx context.Context, key, path string, value any) error {
	if key == "" {
		return errors.New("document: key must not be empty")
	}
	if path == "" {
		return ErrEmptyPath
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	doc, oldOK, err := p.loadDoc(ctx, key)
	if err != nil {
		return err
	}
	// Deep-copy old for index diffing (setPath mutates in place).
	var oldCopy any
	if oldOK {
		if b, err := json.Marshal(doc); err == nil {
			oldCopy, _ = decodeDoc(b)
		}
	}
	newRoot, err := setPath(doc, splitPath(path), value)
	if err != nil {
		return err
	}
	return p.writeDoc(ctx, key, oldCopy, oldOK, newRoot, true, nil)
}

// setPath: container type decides segment meaning. Maps take any segment
// as a key (including numeric); arrays require a canonical index; nil
// creates an object. Arrays are never auto-created/extended.
func setPath(cur any, segs []string, value any) (any, error) {
	seg := segs[0]
	rest := segs[1:]
	switch c := cur.(type) {
	case []any:
		idx, isIdx := parseIndexSegment(seg)
		if !isIdx {
			return nil, fmt.Errorf("%w: expected array index, got segment %q", ErrTypeMismatch, seg)
		}
		if idx < 0 || idx >= len(c) {
			return nil, fmt.Errorf("document: array index %d out of range (len=%d) at segment %q — arrays are only indexed, never auto-extended", idx, len(c), seg)
		}
		if len(rest) == 0 {
			c[idx] = value
			return c, nil
		}
		child, err := setPath(c[idx], rest, value)
		if err != nil {
			return nil, err
		}
		c[idx] = child
		return c, nil
	case map[string]any:
		if len(rest) == 0 {
			c[seg] = value
			return c, nil
		}
		child, err := setPath(c[seg], rest, value)
		if err != nil {
			return nil, err
		}
		c[seg] = child
		return c, nil
	case nil:
		obj := map[string]any{}
		if len(rest) == 0 {
			obj[seg] = value
			return obj, nil
		}
		child, err := setPath(nil, rest, value)
		if err != nil {
			return nil, err
		}
		obj[seg] = child
		return obj, nil
	default:
		return nil, fmt.Errorf("%w: expected object or array at segment %q, got %T", ErrTypeMismatch, seg, cur)
	}
}

// Delete removes the field at path within the document at key. Missing
// documents, missing paths, and (deliberately, for leniency on a
// best-effort cleanup operation) paths that can't be navigated due to a
// type mismatch are all silent no-ops — Delete never errors on "there was
// nothing to delete", only on a genuine storage failure.
func (p *Plugin) Delete(ctx context.Context, key, path string) error {
	if key == "" {
		return errors.New("document: key must not be empty")
	}
	if path == "" {
		return ErrEmptyPath
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	doc, ok, err := p.loadDoc(ctx, key)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	var oldCopy any
	if b, err := json.Marshal(doc); err == nil {
		oldCopy, _ = decodeDoc(b)
	}
	newRoot, changed := deletePath(doc, splitPath(path))
	if !changed {
		return nil // no rewrite: cannot resurrect a concurrently deleted doc
	}
	return p.writeDoc(ctx, key, oldCopy, true, newRoot, true, nil)
}

func deletePath(cur any, segs []string) (any, bool) {
	seg := segs[0]
	rest := segs[1:]
	switch c := cur.(type) {
	case []any:
		idx, isIdx := parseIndexSegment(seg)
		if !isIdx || idx < 0 || idx >= len(c) {
			return cur, false
		}
		if len(rest) == 0 {
			out := make([]any, 0, len(c)-1)
			out = append(out, c[:idx]...)
			out = append(out, c[idx+1:]...)
			return out, true
		}
		child, changed := deletePath(c[idx], rest)
		if !changed {
			return cur, false
		}
		c[idx] = child
		return c, true
	case map[string]any:
		v, exists := c[seg]
		if !exists {
			return cur, false
		}
		if len(rest) == 0 {
			delete(c, seg)
			return c, true
		}
		child, changed := deletePath(v, rest)
		if !changed {
			return cur, false
		}
		c[seg] = child
		return c, true
	default:
		return cur, false
	}
}
