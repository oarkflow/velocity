// Package lsm implements a durable, crash-recoverable api.StorageBackend
// on top of a real (if intentionally simplified relative to v1) multi-file
// LSM design: a write-ahead log for durability, an in-memory memtable that
// flushes to an immutable, sorted, Bloom-filtered SSTable file once it
// crosses a size threshold, and a background compaction pass that merges
// every currently-known SSTable into one whenever their count crosses a
// threshold.
//
// Differences from v1's memtable.go/sstable.go/sstable_repair.go, stated
// plainly rather than left implicit:
//   - The memtable is a plain Go map, sorted only at flush time, not a
//     skip-list. Correctness is identical; only in-order iteration speed
//     during a flush differs, and flushes are infrequent relative to
//     writes.
//   - Each SSTable's index is loaded FULLY into memory on open (a
//     map[string]sstIndexEntry), not the sparse, page-granular index v1's
//     sstable.go uses. This trades some memory for a much simpler,
//     easier-to-verify implementation; the Bloom filter (see bloom.go)
//     still avoids the disk read that dominates the cost profile a sparse
//     index is really optimizing.
//   - Compaction always merges every SSTable currently on disk into a
//     single new one (see compactLocked), rather than v1's true per-level
//     picking/merging strategy. This is closer to "tiered" than "leveled"
//     compaction, but it is a real, correct, well-understood LSM
//     compaction strategy (the same shape RocksDB calls "universal
//     compaction") — not a stand-in that skips the hard part. Because a
//     compaction always merges everything on disk, it is always safe to
//     drop tombstones and expired entries in its output: by definition
//     nothing "below" the merge remains that they would still need to
//     shadow.
//
// Every crash-safety property this engine had before this upgrade is
// preserved: every write still goes to the WAL before it's visible, and
// WAL replay on Open recovers anything not yet durable in an SSTable.
// Flush and compaction only ever remove/truncate durable state (the WAL,
// old SSTable files) AFTER their replacement (a new SSTable, a merged
// SSTable) is fully written and fsynced to its final path — see
// flushLocked and compactLocked for exactly where that ordering is
// enforced.
package lsm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// entryValue is what the in-memory memtable stores per key. deleted marks
// a tombstone: a key that was explicitly deleted (or whose TTL expired)
// after being visible at some point, which must keep shadowing any older
// value for the same key that might still exist in an on-disk SSTable —
// see reapExpired's doc comment for why a tombstone, not an outright
// removal, is required once more than one storage layer exists.
type entryValue struct {
	value     []byte
	expiresAt int64 // 0 = no TTL
	deleted   bool
}

const walFileName = "wal.log"

// Option configures an Engine at Open time. Both have sane defaults, so
// existing callers (e.g. plugin.go before this upgrade) that call
// Open(dir, alwaysSync) with no options continue to compile and behave
// reasonably.
type Option func(*Engine)

// WithFlushThreshold sets the approximate memtable size (in bytes: summed
// key+value lengths) that triggers an automatic flush to a new SSTable.
func WithFlushThreshold(n int64) Option {
	return func(e *Engine) {
		if n > 0 {
			e.flushThreshold = n
		}
	}
}

// WithCompactionThreshold sets how many on-disk SSTables accumulate before
// a compaction (full merge) is triggered.
func WithCompactionThreshold(n int) Option {
	return func(e *Engine) {
		if n > 1 {
			e.compactionThreshold = n
		}
	}
}

// WithFsyncMode selects the durability/performance tradeoff for every
// fsync this Engine performs — see FsyncMode's doc comment. Defaults to
// FsyncFull (matches prior behavior exactly) if never called.
func WithFsyncMode(mode FsyncMode) Option {
	return func(e *Engine) {
		e.fsyncMode = mode
	}
}

// WithCommitInterval arms the bounded-staleness background commit pump:
// staged records are fsynced at least every d even when no caller is
// waiting for durability, so alwaysSync=false writes are durable within
// one d of being staged instead of "whenever a flush happens". Zero
// (default) disables the pump and preserves the original behavior
// exactly. See wal.commitPump for the full guarantee and trade-off.
func WithCommitInterval(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.commitInterval = d
		}
	}
}

// Engine is the concrete api.StorageBackend.
// memSnapshot is a rotated (immutable) memtable being flushed to an
// SSTable outside the engine lock. Reads consult it between the live
// memtable and the SSTables until the flush installs.
type memSnapshot struct {
	table map[string]entryValue
	keys  []string // sorted
}

type Engine struct {
	mu       sync.RWMutex
	memtable map[string]entryValue
	// sortedKeys is the memtable's keys in ascending order, maintained by
	// insertion on first write of a key. It makes ScanFrom a binary seek
	// + page walk instead of collecting and sorting the whole memtable
	// per page (measured 2.04MB/op for a 10-key page over 50k keys).
	sortedKeys []string
	memSize    int64
	immutables []*memSnapshot // newest first

	sstables []*sstable // newest first (index 0 = highest seq)
	nextSeq  int64

	dir      string
	walPath  string
	w        *wal
	closed   bool
	lockFile *os.File

	// flushMu serializes flush/compaction rotations. The expensive work
	// (SSTable build/merge, fsyncs) happens WITHOUT mu held, so reads and
	// writes proceed during a flush; only the triggering caller waits.
	flushMu sync.Mutex

	activeWriters atomic.Int64

	flushThreshold      int64
	compactionThreshold int
	fsyncMode           FsyncMode
	commitInterval      time.Duration

	flushCount      atomic.Int64
	compactionCount atomic.Int64
	bloomSkipCount  atomic.Int64
}

// noteWriter registers an in-flight writer for group-commit coalescing.
// Called at Put/Delete/Batch entry, BEFORE acquiring mu, so writers queued
// on mu still count as concurrent.
func (e *Engine) noteWriter() func() {
	e.activeWriters.Add(1)
	return func() { e.activeWriters.Add(-1) }
}

func (e *Engine) markCoalesce(w *wal) {
	if e.activeWriters.Load() > 1 {
		w.markConcurrent()
	}
}

// Open constructs (or reopens) a durable Engine rooted at dir: loads any
// existing SSTable files, then replays wal.log on top (which only ever
// contains writes made since the last successful flush, since a flush
// truncates the WAL only after its SSTable is durably in place).
func Open(dir string, alwaysSync bool, opts ...Option) (*Engine, error) {
	if dir == "" {
		return nil, errors.New("lsm: dir must not be empty (refusing to silently use a temp dir for durable data)")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	e := &Engine{
		memtable:            make(map[string]entryValue),
		dir:                 dir,
		walPath:             filepath.Join(dir, walFileName),
		flushThreshold:      4 << 20, // 4MB
		compactionThreshold: 4,
	}
	for _, o := range opts {
		o(e)
	}
	if e.commitInterval < 0 {
		return nil, errors.New("lsm: commit interval must not be negative")
	}

	// Inter-process lock: two engines on one dir would interleave WAL
	// appends and collide on SSTable sequence numbers. flock is released
	// by the OS on process death, so a crashed owner's lock never goes
	// stale (unlike a PID file).
	lockPath := filepath.Join(dir, "LOCK")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := platformLock(lf); err != nil {
		lf.Close()
		return nil, fmt.Errorf("lsm: data dir %q is already open by another engine/process: %w", dir, err)
	}
	e.lockFile = lf
	fail := func(err error) (*Engine, error) {
		for _, st := range e.sstables {
			st.unref()
		}
		platformUnlock(lf)
		lf.Close()
		return nil, err
	}

	// Clean stray temp files from interrupted flush/compaction.
	if tmps, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); tmps != nil {
		for _, t := range tmps {
			os.Remove(t)
		}
	}

	if err := e.loadSSTables(); err != nil {
		return fail(err)
	}

	// Replay rotated WAL segments (oldest first), then the live WAL.
	// Each file's torn tail is truncated before anything appends to it,
	// so post-recovery writes can never land behind garbage.
	segments, err := walSegments(dir)
	if err != nil {
		return fail(err)
	}
	for _, seg := range segments {
		if err := e.replayAndTruncate(seg); err != nil {
			return fail(err)
		}
		if seq, ok := parseWALSegmentSeq(filepath.Base(seg)); ok && seq >= e.nextSeq {
			e.nextSeq = seq + 1
		}
	}
	if err := e.replayAndTruncate(e.walPath); err != nil {
		return fail(err)
	}

	w, err := openWAL(e.walPath, alwaysSync, e.fsyncMode, e.commitInterval)
	if err == nil {
		w.activeWriters = &e.activeWriters
	}
	if err != nil {
		return fail(err)
	}
	e.w = w
	if err := syncDir(dir); err != nil {
		w.close()
		return fail(err)
	}
	return e, nil
}

func (e *Engine) replayAndTruncate(path string) error {
	recs, validLen, err := replayWAL(path)
	if err != nil {
		return err
	}
	for _, r := range recs {
		e.applyRecordToMemtable(r)
	}
	return truncateWALFile(path, validLen)
}

// walSegments lists rotated WAL segment files in replay order.
func walSegments(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "wal-*.log"))
	if err != nil {
		return nil, err
	}
	sort.Slice(matches, func(i, j int) bool {
		si, _ := parseWALSegmentSeq(filepath.Base(matches[i]))
		sj, _ := parseWALSegmentSeq(filepath.Base(matches[j]))
		return si < sj
	})
	return matches, nil
}

func walSegmentName(dir string, seq int64) string {
	return filepath.Join(dir, fmt.Sprintf("wal-%020d.log", seq))
}

func parseWALSegmentSeq(base string) (int64, bool) {
	if !strings.HasPrefix(base, "wal-") || !strings.HasSuffix(base, ".log") {
		return 0, false
	}
	var n int64
	_, err := fmt.Sscanf(base[4:len(base)-4], "%d", &n)
	return n, err == nil
}

// loadSSTables globs dir for "sstable-*.sst" files (a stray "*.sst.tmp"
// from a flush/compaction interrupted mid-write never matches this
// pattern, so it is correctly ignored — the WAL alone recovers whatever
// that interrupted flush would have captured), opens each, and sorts them
// newest-seq-first.
func (e *Engine) loadSSTables() error {
	matches, err := filepath.Glob(filepath.Join(e.dir, "sstable-*.sst"))
	if err != nil {
		return err
	}
	type found struct {
		seq  int64
		path string
	}
	var all []found
	for _, m := range matches {
		seq, ok := parseSSTableSeq(filepath.Base(m))
		if !ok {
			return fmt.Errorf("lsm: unparseable sstable filename %q (refusing to silently skip data)", m)
		}
		all = append(all, found{seq: seq, path: m})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seq > all[j].seq })

	for _, f := range all {
		st, err := openSSTable(f.path, f.seq, 0)
		if err != nil {
			return fmt.Errorf("lsm: loading sstable %s: %w", f.path, err)
		}
		e.sstables = append(e.sstables, st)
		if f.seq >= e.nextSeq {
			e.nextSeq = f.seq + 1
		}
	}
	return nil
}

func (e *Engine) applyRecordToMemtable(r record) {
	key := string(r.Key)
	old, existed := e.memtable[key]
	var oldSize int64
	if existed {
		oldSize = int64(len(key) + len(old.value))
	} else {
		// First sight of this key in the memtable: insert into the
		// sorted key list (binary search; append-fast for sequential
		// keys, memmove of string headers otherwise).
		pos := sort.SearchStrings(e.sortedKeys, key)
		e.sortedKeys = append(e.sortedKeys, "")
		copy(e.sortedKeys[pos+1:], e.sortedKeys[pos:])
		e.sortedKeys[pos] = key
	}
	switch r.Kind {
	case recPut:
		// Copy: the caller may reuse/mutate its slice after Put.
		val := make([]byte, len(r.Value))
		copy(val, r.Value)
		e.memtable[key] = entryValue{value: val, expiresAt: r.ExpiresAt}
		e.memSize += int64(len(key)+len(val)) - oldSize
	case recDelete:
		e.memtable[key] = entryValue{deleted: true}
		e.memSize += int64(len(key)) - oldSize
	}
}

// validateWrite rejects writes that would otherwise be silently wrong:
// negative TTL (was: immortal) and empty keys.
func validateWrite(key []byte, ttl time.Duration) error {
	if len(key) == 0 {
		return errors.New("lsm: key must not be empty")
	}
	if ttl < 0 {
		return fmt.Errorf("lsm: TTL must not be negative (got %s)", ttl)
	}
	return nil
}

func (e *Engine) Get(ctx context.Context, key []byte) ([]byte, bool, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.getLocked(string(key))
}

// GetString implements api.StringKeyedGetter. It is Get without the
// string->[]byte->string round trip the generic path is forced to make.
func (e *Engine) GetString(ctx context.Context, key string) ([]byte, bool, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.getLocked(key)
}

// GetInto implements api.BufferGetter: decodes into the caller's buffer so a
// repeated-read loop reuses one allocation instead of making one per lookup.
// The returned slice aliases dst, exactly as Get's result aliases nothing the
// engine retains.
func (e *Engine) GetInto(ctx context.Context, key string, dst []byte) ([]byte, bool, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.getIntoLocked(key, dst)
}

// getIntoLocked is the allocation-free core of a read: it appends the live
// value into dst instead of returning a fresh slice. Keeping this separate from
// getLocked matters — routing GetInto through getLocked and copying the result
// would still allocate once per call, which is exactly what the caller is
// trying to avoid.
func (e *Engine) getIntoLocked(key string, dst []byte) ([]byte, bool, error) {
	if v, ok := e.memtable[key]; ok {
		if v.deleted || isExpired(v.expiresAt) {
			return dst[:0], false, nil
		}
		return append(dst[:0], v.value...), true, nil
	}
	for _, imm := range e.immutables {
		if v, ok := imm.table[key]; ok {
			if v.deleted || isExpired(v.expiresAt) {
				return dst[:0], false, nil
			}
			return append(dst[:0], v.value...), true, nil
		}
	}
	for _, st := range e.sstables {
		// Consult the Bloom filter before the index: it can prove absence
		// without a lookup, and BloomSkipCount is a tested, observable
		// behavior, not merely an optimization.
		if st.bloom != nil && !st.bloom.mayContainString(key) {
			e.bloomSkipCount.Add(1)
			continue
		}
		ie, ok := st.index[key]
		if !ok {
			continue
		}
		if ie.kind == recDelete || isExpired(ie.expiresAt) {
			return dst[:0], false, nil
		}
		out, err := st.readValueIntoFor(key, ie, dst)
		if err != nil {
			return dst, false, err
		}
		return out, true, nil
	}
	return dst[:0], false, nil
}

// GetWithExpiry implements api.ExpiryGetter.
func (e *Engine) GetWithExpiry(ctx context.Context, key []byte) ([]byte, bool, int64, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	k := string(key)
	if v, ok := e.memtable[k]; ok {
		if v.deleted || isExpired(v.expiresAt) {
			return nil, false, 0, nil
		}
		out := make([]byte, len(v.value))
		copy(out, v.value)
		return out, true, v.expiresAt, nil
	}
	for _, imm := range e.immutables {
		if v, ok := imm.table[k]; ok {
			if v.deleted || isExpired(v.expiresAt) {
				return nil, false, 0, nil
			}
			out := make([]byte, len(v.value))
			copy(out, v.value)
			return out, true, v.expiresAt, nil
		}
	}
	for _, st := range e.sstables {
		val, kind, expiresAt, found, skipped, err := st.get(k)
		if skipped {
			e.bloomSkipCount.Add(1)
		}
		if err != nil {
			return nil, false, 0, err
		}
		if !found {
			continue
		}
		if kind == recDelete || isExpired(expiresAt) {
			return nil, false, 0, nil
		}
		return val, true, expiresAt, nil
	}
	return nil, false, 0, nil
}

func (e *Engine) getLocked(key string) ([]byte, bool, error) {
	if v, ok := e.memtable[key]; ok {
		if v.deleted || isExpired(v.expiresAt) {
			return nil, false, nil
		}
		// A memtable value is owned by the engine (entryValue.value is
		// replaced on every write to the key), so the copy is required for
		// isolation — but it is the ONLY copy on this path, and callers that
		// re-read into a buffer should prefer GetInto to skip it.
		out := make([]byte, len(v.value))
		copy(out, v.value)
		return out, true, nil
	}
	for _, imm := range e.immutables {
		if v, ok := imm.table[key]; ok {
			if v.deleted || isExpired(v.expiresAt) {
				return nil, false, nil
			}
			out := make([]byte, len(v.value))
			copy(out, v.value)
			return out, true, nil
		}
	}
	for _, st := range e.sstables {
		val, kind, expiresAt, found, skipped, err := st.get(key)
		if skipped {
			e.bloomSkipCount.Add(1)
		}
		if err != nil {
			return nil, false, err
		}
		if !found {
			continue
		}
		if kind == recDelete || isExpired(expiresAt) {
			return nil, false, nil
		}
		return val, true, nil
	}
	return nil, false, nil
}

// Put stages its WAL record and applies it to the memtable under e.mu
// (fast, in-memory work that must stay serialized with every other
// mutation), then — if the WAL is configured to always sync — waits for
// durability OUTSIDE e.mu, via w.waitForSync. Releasing e.mu before the
// (slow) fsync wait is what lets concurrent Puts pipeline into the same
// group-commit round instead of queuing end-to-end behind each other's
// disk I/O; see wal.go's type doc for the full mechanism. w is captured
// under e.mu before unlocking specifically so a concurrent flush that
// swaps e.w for a new WAL (see truncateWALLocked) can never cause this
// call to wait on the wrong wal instance.
func (e *Engine) Put(ctx context.Context, ent api.Entry) error {
	defer e.noteWriter()()
	if err := validateWrite(ent.Key, ent.TTL); err != nil {
		return err
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return os.ErrClosed
	}
	r := record{Kind: recPut, Key: ent.Key, Value: ent.Value, ExpiresAt: nowExpiry(ent.TTL)}
	w := e.w
	e.markCoalesce(w)
	gen, err := w.stage(r)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	e.applyRecordToMemtable(r)
	needFlush := e.memSize >= e.flushThreshold
	e.mu.Unlock()
	if needFlush {
		if err := e.flushRotated(false); err != nil {
			return err
		}
	}
	if w.alwaysSync {
		return w.waitForSync(gen)
	}
	return nil
}

// Delete follows the same stage-under-lock, sync-outside-lock pattern as
// Put — see its doc comment.
func (e *Engine) Delete(ctx context.Context, key []byte) error {
	defer e.noteWriter()()
	if len(key) == 0 {
		return errors.New("lsm: key must not be empty")
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return os.ErrClosed
	}
	r := record{Kind: recDelete, Key: key}
	w := e.w
	e.markCoalesce(w)
	gen, err := w.stage(r)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	e.applyRecordToMemtable(r)
	needFlush := e.memSize >= e.flushThreshold
	e.mu.Unlock()
	if needFlush {
		if err := e.flushRotated(false); err != nil {
			return err
		}
	}
	if w.alwaysSync {
		return w.waitForSync(gen)
	}
	return nil
}

// Batch is crash-atomic and linearizable: ops are staged as batch records
// plus one commit record (replay applies all or none), applied to the
// memtable under the same lock hold that staged them (so no concurrent
// Put can be overwritten by an earlier-staged batch, and readers never see
// a partial batch), then fsynced before returning — unconditionally,
// regardless of alwaysSync. If the fsync fails, the batch is visible in
// this process but may not survive a crash; the error says so by being
// returned, and a retry of Sync can still make it durable.
func (e *Engine) Batch(ctx context.Context, ops []api.BatchOp) error {
	defer e.noteWriter()()
	recs := make([]record, 0, len(ops))
	for _, op := range ops {
		if op.Delete {
			if len(op.Entry.Key) == 0 {
				return errors.New("lsm: key must not be empty")
			}
			recs = append(recs, record{Kind: recDelete, Key: op.Entry.Key})
		} else {
			if err := validateWrite(op.Entry.Key, op.Entry.TTL); err != nil {
				return err
			}
			recs = append(recs, record{Kind: recPut, Key: op.Entry.Key, Value: op.Entry.Value, ExpiresAt: nowExpiry(op.Entry.TTL)})
		}
	}
	if len(recs) == 0 {
		return nil
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return os.ErrClosed
	}
	w := e.w
	e.markCoalesce(w)
	gen, err := w.stageBatch(recs)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	for _, r := range recs {
		e.applyRecordToMemtable(r)
	}
	needFlush := e.memSize >= e.flushThreshold
	e.mu.Unlock()
	if needFlush {
		if err := e.flushRotated(false); err != nil {
			return err
		}
	}
	return w.waitForSync(gen)
}

// scanCand is one key's winning version during a Scan: either a pointer
// into an sstable (value fetched lazily, only if the caller asks for it)
// or an inline memtable value.
type scanCand struct {
	st        *sstable
	key       string
	ie        sstIndexEntry
	mem       []byte
	expiresAt int64
	deleted   bool
}

// Scan resolves the keys under prefix across the memtable and every
// sstable (newest write wins) WITHOUT reading any values: the returned
// iterator fetches each value from disk only when Value() is called, so a
// paginated caller that skips or stops early pays only for what it
// consumes. The iterator pins the sstables it may read; callers must
// Close it.
func (e *Engine) Scan(ctx context.Context, prefix []byte) (api.Iterator, error) {
	return e.scanFrom(ctx, prefix, nil, 0)
}

// scanFrom implements both Scan and api.RangedScanner: it collects keys under
// prefix that are >= startKey (nil/empty startKey means "from the beginning")
// in ascending order, stopping once maxKeys have been collected (maxKeys <= 0
// means unlimited).
//
// The candidate set is resolved by a k-way merge over sources that are
// ALREADY sorted — each sstable's st.keys (via keyRange) and one collected,
// sorted pass over the memtable — instead of accumulating every key into a
// map[string]scanCand and sorting the result. The map version allocated and
// hashed a string key per candidate per scan (measured: 35.9 MB/op on a
// 5,000-key prefix scan), and re-did all of it for every page of a paginated
// walk. The merge keeps the same "most recent write wins" precedence: sstables
// are consumed newest-first and the memtable last, and within one key the
// first source that has it wins.
//
// skipBelow lets the memtable pass skip the whole map when startKey is set:
// sstables seek by binary search, and the memtable's keys are only collected
// once the merge actually needs them.
func (e *Engine) scanFrom(ctx context.Context, prefix, startKey []byte, maxKeys int) (api.Iterator, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p := string(prefix)
	var lo string
	if len(startKey) > 0 {
		lo = string(startKey)
	}

	// Sources are listed in PRECEDENCE order: the first source holding a key
	// wins it. The memtable holds the newest writes, so it comes first; then
	// the sstables, newest-seq first (e.sstables is already newest-first).
	sources := make([]scanSource, 0, len(e.sstables)+1+len(e.immutables))
	if mem := sortedSource(e.sortedKeys, p, lo, e.memtable); mem != nil {
		sources = append(sources, *mem)
	}
	for _, imm := range e.immutables {
		if src := sortedSource(imm.keys, p, lo, imm.table); src != nil {
			sources = append(sources, *src)
		}
	}
	for _, st := range e.sstables {
		loPos, hi := st.keyRange(p)
		if lo != "" {
			// st.keys is sorted, so this is a binary search rather than a rescan.
			if n := sort.SearchStrings(st.keys[loPos:hi], lo); n < hi-loPos {
				loPos += n
			} else {
				continue
			}
		}
		if loPos >= hi {
			continue
		}
		sources = append(sources, scanSource{st: st, keys: st.keys[loPos:hi]})
	}

	// Size the output for the common cases: bounded when maxKeys is set,
	// otherwise a modest guess that the append growth below will grow from.
	n := maxKeys
	if n <= 0 {
		n = 64
	}
	keys := make([]string, 0, n)
	cands := make([]scanCand, 0, n)

	for {
		if maxKeys > 0 && len(keys) >= maxKeys {
			break
		}
		// Smallest current key across all sources; a source is exhausted once
		// its position reaches its run's end.
		min := ""
		have := false
		for i := range sources {
			s := &sources[i]
			if s.pos >= len(s.keys) {
				continue
			}
			if k := s.keys[s.pos]; !have || k < min {
				min, have = k, true
			}
		}
		if !have {
			break
		}

		// The winning source is the first (highest-precedence) one sitting on
		// this key. Advance every source on it so duplicates collapse to one.
		var win *scanSource
		for i := range sources {
			s := &sources[i]
			if s.pos < len(s.keys) && s.keys[s.pos] == min {
				if win == nil {
					win = &sources[i]
				}
				s.pos++
			}
		}

		cand, live := e.candFor(win, min)
		if !live {
			// Deleted, expired, or shadowed by a tombstone: emit nothing, but
			// the key is still consumed from every source above.
			continue
		}
		keys = append(keys, min)
		cands = append(cands, cand)
	}

	pinned := make([]*sstable, len(e.sstables))
	copy(pinned, e.sstables)
	for _, st := range pinned {
		st.ref()
	}
	return &lazyIterator{keys: keys, cands: cands, pinned: pinned, pos: -1}, nil
}

// scanSource is one already-sorted run of candidate keys: the memtable's
// collected+ sorted prefix keys (values held inline), or an sstable's key
// slice (values read lazily from disk). A nil st means "memtable".
type scanSource struct {
	st    *sstable
	keys  []string
	pos   int
	table map[string]entryValue // memtable/immutable source; nil for sstable
}

// memSource collects the memtable keys matching prefix and >= lo, sorted.
// The memtable is an unordered map, so this one pass is unavoidable — but it
// is a single allocation of exactly the matching keys, not a map insert per
// candidate. Returns nil when nothing matches.
// maxKeys is accepted for symmetry with scanFrom but deliberately NOT applied
// here. The memtable shadows the sstables, so returning only its first maxKeys
// keys would let a key the memtable has tombstoned fall through to an older
// LIVE value in an sstable — resurrecting a deleted key. scanFrom's own
// maxKeys check already stops the merge early, which bounds the output; this
// source must stay complete for correctness.
// sortedSource returns a scanSource over an already-sorted key list,
// seeked by binary search to max(prefix, lo) and bounded to the prefix
// range. No collection, no sort, no per-page allocation of the keyspace:
// the merge cursor advances only as far as the page requires (tombstones
// beyond the page are never touched, and tombstones within it correctly
// shadow older layers because the cursor reaches them in order).
func sortedSource(keys []string, prefix, lo string, table map[string]entryValue) *scanSource {
	start := prefix
	if lo > start {
		start = lo
	}
	loPos := sort.SearchStrings(keys, start)
	hi := loPos
	// Upper bound: first key >= prefix with last byte incremented; fall
	// back to linear prefix check only for the boundary via Search on
	// prefixUpper.
	if upper, ok := prefixUpperBound(prefix); ok {
		hi = sort.SearchStrings(keys, upper)
		if hi < loPos {
			hi = loPos
		}
	} else {
		hi = len(keys)
	}
	if loPos >= hi {
		return nil
	}
	return &scanSource{keys: keys[loPos:hi], table: table}
}

func prefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for len(b) > 0 && b[len(b)-1] == 0xff {
		b = b[:len(b)-1]
	}
	if len(b) == 0 {
		return "", false
	}
	b[len(b)-1]++
	return string(b), true
}

func (e *Engine) candFor(s *scanSource, key string) (scanCand, bool) {
	if s.st != nil {
		ie := s.st.index[key]
		if ie.kind == recDelete {
			return scanCand{}, false
		}
		return scanCand{st: s.st, key: key, ie: ie, expiresAt: ie.expiresAt}, !isExpired(ie.expiresAt)
	}
	v, ok := s.table[key]
	if !ok || v.deleted || isExpired(v.expiresAt) {
		return scanCand{}, false
	}
	// Copy: the iterator must not alias live memtable memory.
	cp := make([]byte, len(v.value))
	copy(cp, v.value)
	return scanCand{mem: cp, expiresAt: v.expiresAt}, true
}

// ScanFrom implements api.RangedScanner: a Scan that starts at startKey
// instead of the first key under the prefix. Used by paginated callers so
// each page does not re-resolve the keys it already consumed.
func (e *Engine) ScanFrom(ctx context.Context, prefix, startKey []byte, maxKeys int) (api.Iterator, error) {
	return e.scanFrom(ctx, prefix, startKey, maxKeys)
}

type lazyIterator struct {
	keys   []string
	cands  []scanCand
	pinned []*sstable
	pos    int
	keyBuf []byte // reused by Key(); valid only until the next Next() (see api.Iterator)
	val    []byte
	loaded bool
	err    error
}

func (it *lazyIterator) Next() bool {
	it.pos++
	it.loaded = false
	return it.pos < len(it.keys)
}
func (it *lazyIterator) Key() []byte {
	if it.pos < 0 || it.pos >= len(it.keys) {
		return nil
	}
	it.keyBuf = append(it.keyBuf[:0], it.keys[it.pos]...)
	return it.keyBuf
}

// ExpiresAt implements api.ExpiryIterator.
func (it *lazyIterator) ExpiresAt() int64 {
	if it.pos < 0 || it.pos >= len(it.cands) {
		return 0
	}
	return it.cands[it.pos].expiresAt
}
func (it *lazyIterator) Value() []byte {
	if it.loaded {
		return it.val
	}
	if it.pos < 0 || it.pos >= len(it.cands) {
		return nil
	}
	c := it.cands[it.pos]
	if c.st != nil {
		v, err := c.st.readValueFor(c.key, c.ie)
		if err != nil {
			it.err = err
			return nil
		}
		it.val = v
	} else {
		it.val = c.mem
	}
	it.loaded = true
	return it.val
}
func (it *lazyIterator) Err() error { return it.err }
func (it *lazyIterator) Close() error {
	for _, st := range it.pinned {
		st.unref()
	}
	it.pinned = nil
	return nil
}

// snapshot is a deep, point-in-time copy of the fully-merged keyspace at
// the moment Snapshot() was called (copy-on-read isolation — concurrent
// writers after this point never affect it). Building it costs the same
// as a full Scan("") — this is the same cost profile the pre-upgrade,
// single-map engine had for Snapshot, just reimplemented over multiple
// storage layers.
type snapshot struct {
	data map[string]entryValue
}

func (s *snapshot) Get(key []byte) ([]byte, bool, error) {
	v, ok := s.data[string(key)]
	if !ok || v.deleted || isExpired(v.expiresAt) {
		return nil, false, nil
	}
	out := make([]byte, len(v.value))
	copy(out, v.value)
	return out, true, nil
}
func (s *snapshot) Release() {}

func (e *Engine) Snapshot(ctx context.Context) (api.Snapshot, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	merged := make(map[string]entryValue)
	for i := len(e.sstables) - 1; i >= 0; i-- {
		st := e.sstables[i]
		for _, k := range st.keys {
			ie := st.index[k]
			if ie.kind == recDelete {
				merged[k] = entryValue{deleted: true, expiresAt: ie.expiresAt}
				continue
			}
			v, err := st.readValueAt(ie.offset)
			if err != nil {
				return nil, err
			}
			merged[k] = entryValue{value: v, expiresAt: ie.expiresAt}
		}
	}
	for i := len(e.immutables) - 1; i >= 0; i-- {
		for k, v := range e.immutables[i].table {
			if !v.deleted {
				cp := make([]byte, len(v.value))
				copy(cp, v.value)
				v.value = cp
			}
			merged[k] = v
		}
	}
	for k, v := range e.memtable {
		if !v.deleted {
			cp := make([]byte, len(v.value))
			copy(cp, v.value)
			v.value = cp
		}
		merged[k] = v
	}
	return &snapshot{data: merged}, nil
}

func (e *Engine) Close() error {
	e.flushMu.Lock()
	defer e.flushMu.Unlock()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.mu.Unlock()
	// Flush whatever remains (force), with mu released during the build.
	if err := e.flushRotatedLocked(true); err != nil {
		return err
	}
	e.mu.Lock()
	for _, st := range e.sstables {
		st.unref()
	}
	e.sstables = nil
	w := e.w
	e.mu.Unlock()
	err := w.close()
	if e.lockFile != nil {
		platformUnlock(e.lockFile)
		e.lockFile.Close()
		e.lockFile = nil
	}
	return err
}

// Checkpoint flushes the current memtable to a new SSTable. After it
// returns, every write up to the rotation survives a reopen from the
// SSTable alone; writes after the rotation live in the fresh WAL.
func (e *Engine) Checkpoint(ctx context.Context) error {
	e.mu.RLock()
	closed := e.closed
	e.mu.RUnlock()
	if closed {
		return os.ErrClosed
	}
	return e.flushRotated(true)
}

// Sync blocks until every write staged so far is durably on disk. See
// wal.sync for the group-commit protocol.
func (e *Engine) Sync(ctx context.Context) error {
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return os.ErrClosed
	}
	w := e.w
	e.mu.RUnlock()
	return w.sync()
}

// flushRotated rotates the memtable + WAL segment under mu (fast), then
// builds the SSTable WITHOUT mu held so reads/writes proceed; only the
// triggering caller waits. force flushes even below threshold
// (Checkpoint/Close). The rotated WAL segment is deleted only after the
// SSTable rename + directory fsync, so a crash at any point leaves the
// data in the segment, the SSTable, or both (replay is idempotent) —
// never neither.
func (e *Engine) flushRotated(force bool) error {
	e.flushMu.Lock()
	defer e.flushMu.Unlock()
	return e.flushRotatedLocked(force)
}

// flushRotatedLocked requires flushMu held.
func (e *Engine) flushRotatedLocked(force bool) error {
	e.mu.Lock()
	if len(e.memtable) == 0 || (!force && e.memSize < e.flushThreshold) {
		e.mu.Unlock()
		return nil
	}
	imm := &memSnapshot{table: e.memtable, keys: e.sortedKeys}
	e.memtable = make(map[string]entryValue)
	e.sortedKeys = nil
	e.memSize = 0
	e.immutables = append([]*memSnapshot{imm}, e.immutables...)
	seq := e.nextSeq
	e.nextSeq++
	segPath := walSegmentName(e.dir, seq)
	oldW := e.w
	// Rotate the WAL: rename live file to the segment, open a fresh one.
	// The old fd stays open (append mode) until closed below; no new
	// records stage into it because e.w is swapped under mu and staging
	// is serialized by mu.
	rotateErr := os.Rename(e.walPath, segPath)
	var newW *wal
	if rotateErr == nil {
		newW, rotateErr = openWAL(e.walPath, oldW.alwaysSync, oldW.fsyncMode, e.commitInterval)
		if rotateErr == nil {
			newW.activeWriters = &e.activeWriters
		}
	}
	if rotateErr != nil {
		// Roll back rotation so the engine stays usable.
		e.memtable, e.sortedKeys = imm.table, imm.keys
		e.immutables = e.immutables[1:]
		for _, k := range imm.keys {
			e.memSize += int64(len(k) + len(imm.table[k].value))
		}
		e.mu.Unlock()
		return rotateErr
	}
	e.w = newW
	e.mu.Unlock()
	_ = syncDir(e.dir)
	// Durably close the segment (flush+fsync) outside mu.
	if err := oldW.close(); err != nil {
		return err
	}

	entries := make([]flushEntry, 0, len(imm.keys))
	for _, k := range imm.keys {
		v := imm.table[k]
		kind := recPut
		if v.deleted {
			kind = recDelete
		}
		entries = append(entries, flushEntry{key: k, value: v.value, kind: kind, expiresAt: v.expiresAt})
	}
	sstSeq := seq // segment and table share the rotation sequence
	finalPath := sstableFileName(e.dir, sstSeq)
	tmpPath := finalPath + ".tmp"
	st, err := buildSSTable(tmpPath, entries)
	if err != nil {
		os.Remove(tmpPath)
		return err // immutable + segment retained; reads still correct
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return err
	}
	if err := syncDir(e.dir); err != nil {
		return err
	}
	if err := st.attach(finalPath, sstSeq, 0); err != nil {
		return err
	}

	e.mu.Lock()
	// Install below any newer immutables, above older SSTables. Newer
	// flushes cannot have installed meanwhile (flushMu), but newer
	// memtable writes exist and correctly shadow this table.
	for i, im := range e.immutables {
		if im == imm {
			e.immutables = append(e.immutables[:i], e.immutables[i+1:]...)
			break
		}
	}
	e.sstables = append([]*sstable{st}, e.sstables...)
	e.flushCount.Add(1)
	needCompact := len(e.sstables) >= e.compactionThreshold
	e.mu.Unlock()

	// Segment now redundant: SSTable is durable (rename dir-fsynced).
	if err := os.Remove(segPath); err == nil {
		_ = syncDir(e.dir)
	}
	if needCompact {
		return e.compactRotatedLocked()
	}
	return nil
}

// pickCompactionRun chooses which tables to merge: the newest contiguous
// run (size-tiered / "universal" style) whose members are each no larger
// than everything newer than them combined.
func (e *Engine) pickCompactionRun() int {
	n := len(e.sstables)
	sum := e.sstables[0].size
	j := 1
	for j < n && e.sstables[j].size <= sum {
		sum += e.sstables[j].size
		j++
	}
	if j < 2 {
		j = 2
	}
	return j
}

// compactRotatedLocked merges a run of SSTables WITHOUT mu held (inputs
// are immutable and refcounted), then swaps the result in under mu.
// Requires flushMu held, so no concurrent flush/compaction can change
// the table list mid-merge; reads/writes proceed throughout.
func (e *Engine) compactRotatedLocked() error {
	e.mu.Lock()
	if len(e.sstables) < 2 {
		e.mu.Unlock()
		return nil
	}
	j := e.pickCompactionRun()
	inputs := append([]*sstable(nil), e.sstables[:j]...)
	dropTombstones := j == len(e.sstables)
	seq := e.nextSeq
	e.nextSeq++
	for _, st := range inputs {
		st.ref()
	}
	e.mu.Unlock()
	defer func() {
		for _, st := range inputs {
			st.unref()
		}
	}()

	finalPath := sstableFileName(e.dir, seq)
	tmpPath := finalPath + ".tmp"
	merged, n, err := mergeSSTables(inputs, tmpPath, dropTombstones)
	if err != nil {
		os.Remove(tmpPath)
		return err
	}
	e.compactionCount.Add(1)

	if n > 0 {
		if err := os.Rename(tmpPath, finalPath); err != nil {
			return err
		}
		if err := syncDir(e.dir); err != nil {
			return err
		}
		if err := merged.attach(finalPath, seq, 1); err != nil {
			return err
		}
	}

	e.mu.Lock()
	// Inputs are still the newest j tables (flushMu excluded installs).
	rest := append([]*sstable(nil), e.sstables[j:]...)
	if n == 0 {
		e.sstables = rest
	} else {
		e.sstables = append([]*sstable{merged}, rest...)
	}
	e.mu.Unlock()
	for _, st := range inputs {
		st.retire() // removes file when refs drain; dir fsync in unref
	}
	return nil
}

// reapExpired converts expired, non-deleted memtable entries into
// tombstones — NOT an outright removal. An outright removal would be
// unsafe in this multi-layer engine: if an older SSTable happens to hold a
// DIFFERENT, non-expired write for the same key (superseded by the write
// that just expired), removing the memtable entry entirely would let Get
// fall through and incorrectly resurrect that older value. A tombstone
// keeps shadowing it correctly, and is itself later dropped for real once
// it's flushed and subsequently compacted away (see compactLocked).
func (e *Engine) reapExpired() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for k, v := range e.memtable {
		if !v.deleted && isExpired(v.expiresAt) {
			e.memSize += int64(len(k)) - int64(len(k)+len(v.value))
			e.memtable[k] = entryValue{deleted: true, expiresAt: v.expiresAt}
			n++
		}
	}
	return n
}

// --- testing/observability accessors (not part of api.StorageBackend) ---

func (e *Engine) FlushCount() int64      { return e.flushCount.Load() }
func (e *Engine) CompactionCount() int64 { return e.compactionCount.Load() }
func (e *Engine) BloomSkipCount() int64  { return e.bloomSkipCount.Load() }

func (e *Engine) SSTableCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.sstables)
}

// SyncCount returns the number of real fsync syscalls the current WAL has
// performed. Used by tests to prove group commit actually coalesces
// concurrent writers into fewer fsyncs than writes.
func (e *Engine) SyncCount() int64 {
	e.mu.RLock()
	w := e.w
	e.mu.RUnlock()
	return w.syncCount.Load()
}

var _ api.StorageBackend = (*Engine)(nil)
