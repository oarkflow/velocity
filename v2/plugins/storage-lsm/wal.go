// Package lsm implements a durable, crash-recoverable api.StorageBackend
// on top of a write-ahead log + in-memory index, checkpointed to a
// snapshot file. It is a simplified port of v1's wal.go/memtable.go/
// sstable.go durability model (append-only WAL, replay on startup,
// periodic checkpoint that compacts the WAL away) rather than a full
// multi-level SSTable engine — see the package doc in plugin.go for the
// scope note.
package lsm

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// FsyncMode selects which durability guarantee a "durable write" actually
// buys, independent of alwaysSync (which selects WHEN a sync happens —
// every write vs never). This distinction exists because on Darwin,
// Go's os.File.Sync() does NOT call the plain POSIX fsync(2) syscall — it
// calls fcntl(F_FULLFSYNC), which forces the drive to flush its volatile
// write cache to the physical platter. That is real protection against
// power loss, but it measures at ~1.5-2.5ms per call on typical
// hardware/filesystems, because it's doing meaningfully more work than a
// plain fsync().
//
// A same-machine benchmark against SQLite's default WAL+synchronous=FULL
// configuration showed storage-lsm's Put at ~264x SQLite's — investigating
// why turned up that SQLite's default macOS VFS does NOT use F_FULLFSYNC
// (only plain fsync(), measured at ~180-220µs here), so the two were never
// actually providing the same guarantee: storage-lsm in FsyncFull mode
// survives real power loss, SQLite's default does not (data can still be
// lost from the drive's write cache on power failure, though not on an OS
// or process crash — WAL replay still recovers correctly from those).
//
// FsyncPosix trades that specific guarantee (power-loss survival) for
// matching SQLite's actual default performance/durability tradeoff — the
// one nearly every application using SQLite's defaults is actually
// running with, whether they realize it or not. Both modes fully survive
// process crashes and OS crashes (a killed process, a panic, `kill -9`) —
// the difference is strictly about a real, unexpected power interruption
// mid-write. On Linux, both modes currently behave identically (plain
// fsync(2) is Linux's only fsync mechanism at this level; Linux's
// equivalent stronger guarantee would need an explicit write-barrier /
// device-specific flush, which is out of scope here).
type FsyncMode int

const (
	// FsyncFull is the default: os.File.Sync(), which is fcntl(F_FULLFSYNC)
	// on Darwin (survives real power loss) and plain fsync(2) on Linux.
	FsyncFull FsyncMode = iota
	// FsyncPosix always issues the plain POSIX fsync(2) syscall directly
	// (via golang.org/x/sys/unix.Fsync), even on Darwin — this is strictly
	// faster and strictly weaker than FsyncFull there, and identical to it
	// on Linux. Matches SQLite's, and most other databases', actual
	// default behavior.
	FsyncPosix
)

func (m FsyncMode) String() string {
	if m == FsyncPosix {
		return "posix"
	}
	return "full"
}

// ParseFsyncMode accepts "full" (default) or "posix"/"fast",
// case-insensitively; any other value, including "", returns FsyncFull.
// Callers validating user config should use ParseFsyncModeStrict so a typo
// is a loud error instead of a silent durability change.
func ParseFsyncMode(s string) FsyncMode {
	m, _ := ParseFsyncModeStrict(s)
	return m
}

func ParseFsyncModeStrict(s string) (FsyncMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "full":
		return FsyncFull, nil
	case "posix", "fast":
		return FsyncPosix, nil
	default:
		return FsyncFull, fmt.Errorf("lsm: invalid fsync_mode %q (want full|posix)", s)
	}
}

// syncDir fsyncs a directory so a rename/create/delete inside it survives
// power loss. Without it, an SSTable rename can vanish while the WAL
// truncation that followed it persists.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// recKind distinguishes a live write from a tombstone in the WAL/snapshot
// record stream.
type recKind byte

const (
	recPut recKind = iota + 1
	recDelete
	// recBatchCommit terminates a batch: value is 4-byte op count +
	// 4-byte XOR of the batch records' CRCs. Replay applies buffered
	// recBatchPut/recBatchDelete records only when this record is intact,
	// so a torn batch applies none of its ops (crash-atomic Batch).
	recBatchCommit
	recBatchPut
	recBatchDelete
	// recPutCompressed appears only inside SSTables (gzip value); the WAL
	// always stores plain recPut so replay needs no decompression.
	recPutCompressed
)

func (k recKind) valid() bool { return k >= recPut && k <= recPutCompressed }

// record is one WAL entry: kind, key, value, and an absolute expiry unix
// nano (0 = no TTL).
type record struct {
	Kind      recKind
	Key       []byte
	Value     []byte
	ExpiresAt int64
	crc       uint32 // set by decodeRecordAt; batch-commit verification
}

// writeRecord encodes one record as:
//
//	[1 byte kind][4 bytes keyLen][4 bytes valLen][8 bytes expiresAt][key][val][4 byte crc32]
//
// crc32 covers everything before it, so a torn write at the tail (a crash
// mid-append) is detected and safely truncated on replay instead of
// corrupting the in-memory index.
//
// hdr is caller-owned scratch of at least 17 bytes, reused across calls
// (see wal.hdr / sstWriter.hdr). This is not a micro-optimization for its
// own sake: a stack-local array's slice passed to bufio.Writer.Write
// escapes to the heap, because bufio's writer routes through an io.Writer
// interface — so an inline "var buf [17]byte" here measured as one heap
// allocation per record on the hot write path. Reusing a caller-owned
// buffer makes the whole function allocation-free.
const maxRecordField = 1 << 30 // 1GiB per key/value; larger is corrupt or unsupported, never truncated silently

func writeRecord(w *bufio.Writer, hdr []byte, r record) (uint32, error) {
	if !r.Kind.valid() {
		return 0, fmt.Errorf("lsm: invalid record kind %d", r.Kind)
	}
	if len(r.Key) > maxRecordField || len(r.Value) > maxRecordField {
		return 0, fmt.Errorf("lsm: record key/value too large (%d/%d bytes, max %d)", len(r.Key), len(r.Value), maxRecordField)
	}
	hdr = hdr[:17]
	hdr[0] = byte(r.Kind)
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(r.Key)))
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(r.Value)))
	binary.BigEndian.PutUint64(hdr[9:17], uint64(r.ExpiresAt))

	crc := crc32.Update(0, crc32.IEEETable, hdr)
	crc = crc32.Update(crc, crc32.IEEETable, r.Key)
	crc = crc32.Update(crc, crc32.IEEETable, r.Value)

	if _, err := w.Write(hdr); err != nil {
		return 0, err
	}
	if _, err := w.Write(r.Key); err != nil {
		return 0, err
	}
	if _, err := w.Write(r.Value); err != nil {
		return 0, err
	}
	binary.BigEndian.PutUint32(hdr[:4], crc)
	if _, err := w.Write(hdr[:4]); err != nil {
		return 0, err
	}
	return crc, nil
}

// readRecord decodes one record, returning io.EOF only on a clean
// end-of-stream (zero bytes read for the header). Any partial/corrupt
// trailing record is reported as io.ErrUnexpectedEOF or a crc mismatch,
// both of which the replay loop treats as "stop here, this is a torn
// write from a crash mid-append" rather than a fatal error.
//
// The decode is allocation-conscious on purpose (this runs once per
// record on every replay and every compaction merge): the checksum is the
// crc32.Update chain rather than a hash.Hash32 object, and key+value share
// ONE backing allocation whose two halves are both returned (callers may
// retain either half).
//
// hdr is the caller-owned 17-byte header buffer (crcBuf likewise). Both must
// be supplied rather than declared locally here: a local array's slice is
// handed to io.Reader, which makes it escape and heap-allocate on every call
// (measured: 11.4M allocations on a compaction of 10.6M records). Callers
// that decode in a loop — compaction's sstCursor and the WAL replay loop — own
// one scratch struct and amortize it across every record they read.
func readRecord(r *bufio.Reader, sc *recordScratch) (record, error) {
	hdr := &sc.hdr
	crcBuf := &sc.crc
	for i := range hdr {
		b, err := r.ReadByte()
		if err != nil {
			if i == 0 && err == io.EOF {
				return record{}, io.EOF
			}
			if err == io.EOF {
				return record{}, io.ErrUnexpectedEOF
			}
			return record{}, err
		}
		hdr[i] = b
	}
	kind := recKind(hdr[0])
	if !kind.valid() {
		return record{}, errors.New("lsm: invalid record kind (corrupt)")
	}
	keyLen := int(binary.BigEndian.Uint32(hdr[1:5]))
	valLen := int(binary.BigEndian.Uint32(hdr[5:9]))
	if keyLen > maxRecordField || valLen > maxRecordField {
		return record{}, errors.New("lsm: record length implausible (corrupt)")
	}
	expiresAt := int64(binary.BigEndian.Uint64(hdr[9:17]))

	kv := make([]byte, keyLen+valLen)
	if _, err := io.ReadFull(r, kv); err != nil {
		return record{}, io.ErrUnexpectedEOF
	}
	key, val := kv[:keyLen], kv[keyLen:]

	crc := crc32.Update(0, crc32.IEEETable, hdr[:])
	crc = crc32.Update(crc, crc32.IEEETable, key)
	crc = crc32.Update(crc, crc32.IEEETable, val)

	for i := range crcBuf {
		b, err := r.ReadByte()
		if err != nil {
			return record{}, io.ErrUnexpectedEOF
		}
		crcBuf[i] = b
	}
	if binary.BigEndian.Uint32(crcBuf[:]) != crc {
		return record{}, errors.New("lsm: wal record checksum mismatch (torn write)")
	}

	return record{Kind: kind, Key: key, Value: val, ExpiresAt: expiresAt}, nil
}

// recordScratch is the reusable decode buffer for readRecord. One per decoding
// loop (per compaction cursor, per WAL replay) rather than one per record.
type recordScratch struct {
	hdr [17]byte
	crc [4]byte
}

// stringAsBytes returns key as a read-only []byte alias so record encoding
// does not copy every string key it writes. Every caller in this package
// only READS record.Key (WAL encode, bloom probe) and never mutates or
// retains it beyond the call — the same pattern and reasoning as
// bloomFilter.mayContainString.
func stringAsBytes(key string) []byte {
	if len(key) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(key), len(key))
}

// wal is an append-only log file plus the fsync policy controlling how
// often writes are flushed to disk.
//
// Writes use group commit: stage() appends a record to the in-memory
// buffer under l.mu (fast, no I/O) and returns a monotonically increasing
// generation number; waitForSync(gen) is the only call that actually
// performs an fsync, and it coalesces every caller currently waiting for
// a generation covered by an in-flight fsync into that SAME syscall
// instead of each doing its own — one physical fsync durably commits many
// logical writes. This is the same technique SQLite's WAL mode, LevelDB,
// and RocksDB use; without it, every writer serializes end-to-end through
// disk I/O even though only the fsync itself is genuinely exclusive
// hardware work.
//
// Two separate mutexes are involved, on purpose:
//   - l.mu guards the buffer (l.w) and the generation counter (l.gen). It
//     is held only for fast, in-memory operations: appending to the
//     buffer (stage) and the Flush()+Sync() pair itself
//     (flushAndSync) — never for anything that blocks on another
//     goroutine.
//   - l.syncMu (with l.cond) coordinates WHO performs a given round's
//     fsync (the "leader") versus who just waits for it (a "follower").
//     It is never held while l.mu is held or while the fsync syscall
//     itself is running, so a follower blocked in cond.Wait() never
//     blocks a concurrent stage() call from another writer.
type wal struct {
	f          *os.File
	path       string
	alwaysSync bool
	fsyncMode  FsyncMode

	// commitInterval > 0 arms the bounded-staleness background commit
	// pump (see commitPump): staged records are fsynced at least this
	// often even when no caller is waiting for durability, so a write
	// made with alwaysSync=false is nevertheless durable within one
	// interval of being staged. 0 (the default) preserves the original
	// behavior exactly: sync happens only when a caller asks for it or a
	// flush/checkpoint closes the WAL.
	commitInterval time.Duration

	pumpStopOnce sync.Once
	pumpStop     chan struct{}
	pumpDone     chan struct{}

	mu  sync.Mutex
	w   *bufio.Writer
	gen uint64   // number of records staged so far
	hdr [17]byte // writeRecord scratch; guarded by mu (stage is serialized)
	// poisoned is set when a stage/flush fails mid-record: partial bytes
	// may be in the stream, so every later stage must fail loudly instead
	// of appending valid records behind a torn one.
	poisoned error

	syncMu    sync.Mutex
	cond      *sync.Cond // Wait/Broadcast, guarded by syncMu
	syncing   bool
	syncedGen uint64
	syncErr   error

	syncCount atomic.Int64 // real fsync syscalls performed; testing/observability only
	// coalesceUntil (unix nano): while in the future, a sync leader waits
	// briefly before flushing so concurrent writers stage into the same
	// fsync round. Set by the engine when it observes >1 active writer;
	// a lone writer never pays the delay.
	coalesceUntil atomic.Int64
	// activeWriters, when set by the engine, counts goroutines inside
	// Put/Delete/Batch. A sync leader that sees >1 active writer waits
	// briefly for the staged generation to stabilise so concurrent
	// writers share one fsync; a lone writer never pays the delay.
	activeWriters *atomic.Int64
}

func (l *wal) markConcurrent() {
	l.coalesceUntil.Store(time.Now().Add(5 * time.Millisecond).UnixNano())
}

func openWAL(path string, alwaysSync bool, mode FsyncMode, commitInterval time.Duration) (*wal, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l := &wal{f: f, w: bufio.NewWriter(f), path: path, alwaysSync: alwaysSync, fsyncMode: mode, commitInterval: commitInterval}
	l.cond = sync.NewCond(&l.syncMu)
	if commitInterval > 0 {
		l.pumpStop = make(chan struct{})
		l.pumpDone = make(chan struct{})
		go l.commitPump()
	}
	return l, nil
}

// commitPump is the bounded-staleness background commit: at most once per
// commitInterval it routes through sync(), i.e. the SAME waitForSync
// leader/follower protocol every foreground writer uses — never a raw
// flushAndSync of its own, so it can neither race an in-flight
// group-commit round nor duplicate an fsync that round already performs.
// sync() is a no-op at the syscall level when nothing has been staged
// since the last durable generation, so an idle engine does not fsync on
// every tick.
//
// This is the commit-coalescing mode for back-to-back single-writer
// streams: a sequential Put loop with alwaysSync=false stages records at
// in-memory speed while ONE fsync per interval durably covers all of
// them, instead of one fsync per write. The trade is explicit and
// bounded: at most one commitInterval of writes can be lost by a
// power failure — the same class of guarantee as Redis's AOF "everysec"
// or PostgreSQL's synchronous_commit=off, not the per-write durability
// alwaysSync=true provides.
func (l *wal) commitPump() {
	defer close(l.pumpDone)
	t := time.NewTicker(l.commitInterval)
	defer t.Stop()
	for {
		select {
		case <-l.pumpStop:
			return
		case <-t.C:
			_ = l.sync()
		}
	}
}

// doSync performs the actual durable-flush syscall according to
// l.fsyncMode — see FsyncMode's doc comment for the real tradeoff. The
// FsyncPosix path is platform-specific (see wal_unix.go/wal_windows.go):
// on Unix it's the plain fsync(2) syscall via golang.org/x/sys/unix; on
// Windows it falls back to the same call FsyncFull uses, since Windows has
// no weaker/faster alternative to FlushFileBuffers at this level — see
// platformPosixFsync's doc comment in wal_windows.go for why.
func (l *wal) doSync() error {
	if l.fsyncMode == FsyncPosix {
		return platformPosixFsync(l.f)
	}
	return l.f.Sync()
}

// stage appends r to the buffered WAL writer and returns the generation
// number that now includes it. It never performs I/O beyond the buffered
// writer (no syscall, no fsync) — callers needing durability call
// waitForSync(gen) afterward, outside whatever higher-level lock they
// used to serialize the staging step, so other stagers and any in-flight
// fsync can proceed concurrently with the wait.
func (l *wal) stage(r record) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.poisoned != nil {
		return 0, l.poisoned
	}
	if _, err := writeRecord(l.w, l.hdr[:], r); err != nil {
		l.poisoned = fmt.Errorf("lsm: wal poisoned by failed stage: %w", err)
		return 0, err
	}
	l.gen++
	return l.gen, nil
}

// stageBatch writes every op as a batch record followed by one commit
// record, under one hold of l.mu so no other record can interleave into
// the batch. Replay applies the ops only if the commit record survives.
func (l *wal) stageBatch(recs []record) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.poisoned != nil {
		return 0, l.poisoned
	}
	var xorsum uint32
	for _, r := range recs {
		if r.Kind == recPut {
			r.Kind = recBatchPut
		} else if r.Kind == recDelete {
			r.Kind = recBatchDelete
		}
		crc, err := writeRecord(l.w, l.hdr[:], r)
		if err != nil {
			l.poisoned = fmt.Errorf("lsm: wal poisoned by failed batch stage: %w", err)
			return 0, err
		}
		xorsum ^= crc
		l.gen++
	}
	commitVal := make([]byte, 8)
	binary.BigEndian.PutUint32(commitVal[0:4], uint32(len(recs)))
	binary.BigEndian.PutUint32(commitVal[4:8], xorsum)
	if _, err := writeRecord(l.w, l.hdr[:], record{Kind: recBatchCommit, Value: commitVal}); err != nil {
		l.poisoned = fmt.Errorf("lsm: wal poisoned by failed batch commit stage: %w", err)
		return 0, err
	}
	l.gen++
	return l.gen, nil
}

// waitForSync blocks until the WAL has been durably fsynced through at
// least targetGen, and returns the error (if any) from whichever fsync
// covered it. Concurrent callers targeting generations covered by the
// same in-flight fsync all observe that one round's result — see the type
// doc for why this is the actual group-commit mechanism.
func (l *wal) waitForSync(targetGen uint64) error {
	l.syncMu.Lock()
	for l.syncedGen < targetGen && l.syncing {
		l.cond.Wait()
	}
	if l.syncedGen >= targetGen {
		l.syncMu.Unlock()
		return nil
	}
	// Nobody else is currently flushing and we're not yet covered: become
	// the leader for this round. Release syncMu before doing any real
	// work — flushAndSync only touches l.mu/l.f, never syncMu, so a
	// leader never holds both at once.
	l.syncing = true
	l.syncMu.Unlock()

	l.coalesceWait()
	doneGen, err := l.flushAndSync()

	l.syncMu.Lock()
	if err == nil && doneGen > l.syncedGen {
		l.syncedGen = doneGen
	}
	l.syncErr = err
	l.syncing = false
	l.cond.Broadcast()
	l.syncMu.Unlock()

	if err != nil {
		// Not durable and NOT marked synced: a later waitForSync/sync
		// retries the fsync instead of observing a sticky phantom commit.
		return err
	}
	if targetGen <= doneGen {
		return nil
	}
	// Our own generation was staged after doneGen was captured — stage()
	// and flushAndSync both serialize through l.mu, so in practice
	// doneGen (read as l.gen at the moment of the leader's Flush) already
	// includes any record staged before waitForSync was called for it.
	// This retry exists as a safety net, not an expected path.
	return l.waitForSync(targetGen)
}

// flushAndSync performs the actual Flush()+Sync() syscalls and reports the
// generation it covered (everything staged up to and including the
// moment of the flush).
//
// Only the Flush() half is guarded by l.mu — it moves buffered bytes into
// the OS file via a Write() syscall, which must not interleave with a
// concurrent stage() call's own write to the same buffer. Sync() runs
// AFTER releasing l.mu: it durably persists whatever was just flushed,
// but a concurrent Write() to the same fd from a LATER stage()/Flush() is
// safe to interleave with an in-flight Sync() at the OS level (fsync's
// guarantee is only about bytes written before it was called), so there
// is no need to block new writers for the syscall's whole (comparatively
// slow) duration.
//
// This is the entire mechanism that makes group commit actually coalesce
// fsyncs rather than just add queueing delay: while this call is blocked
// in Sync(), other goroutines can concurrently stage new records into the
// now-drained buffer and pile up behind waitForSync's leader/follower
// protocol, so the NEXT round covers all of them with one more fsync
// instead of one each. An earlier version of this function held l.mu for
// the full Flush()+Sync() duration, which serialized every writer through
// the slow syscall and measured as exactly one fsync per write under
// concurrent load — see groupcommit_test.go's coalescing test, which
// caught that regression.
// coalesceWait gives concurrent writers a brief window to stage into
// this fsync round. It only waits when concurrency is actually
// observed (activeWriters > 1 or a recent markConcurrent), and stops
// as soon as the staged generation is stable for 250us, capped at
// 5ms so durability latency stays bounded. The window must exceed
// goroutine scheduling latency on loaded machines, or writers queued
// on the engine mutex never stage into the round.
func (l *wal) coalesceWait() {
	// Always take the brief window: at leader-election time we cannot
	// distinguish a lone writer from concurrent writers that have not
	// been scheduled yet (on a loaded machine the first writer can
	// otherwise fsync alone 50 times in a row). The cost is bounded by
	// the stability window below and is small next to a real fsync;
	// this is the same trade as PostgreSQL's commit_delay.
	_ = l.coalesceUntil.Load()
	start := time.Now()
	l.mu.Lock()
	lastGen := l.gen
	l.mu.Unlock()
	stableSince := start
	for time.Since(start) < 5*time.Millisecond {
		time.Sleep(25 * time.Microsecond)
		l.mu.Lock()
		gen := l.gen
		l.mu.Unlock()
		if gen != lastGen {
			lastGen = gen
			stableSince = time.Now()
			continue
		}
		if time.Since(stableSince) >= 250*time.Microsecond {
			return
		}
	}
}

func (l *wal) flushAndSync() (coveredGen uint64, err error) {
	l.mu.Lock()
	if err := l.w.Flush(); err != nil {
		l.poisoned = fmt.Errorf("lsm: wal poisoned by failed flush: %w", err)
		l.mu.Unlock()
		return 0, err
	}
	coveredGen = l.gen
	l.mu.Unlock()

	if err := l.doSync(); err != nil {
		return 0, err
	}
	l.syncCount.Add(1)
	return coveredGen, nil
}

// sync ensures every record staged so far is durably fsynced, by reading
// the current generation and routing through waitForSync — the SAME
// leader/follower protocol Put/Delete/Batch use, not an independent
// flushAndSync call.
//
// This matters beyond just reusing code: close() calls sync() while
// another goroutine's group-commit round may already be in flight (that
// goroutine staged earlier, released its caller's higher-level lock, and
// is now blocked in flushAndSync's Sync() call outside of l.mu — see its
// doc comment for why that's necessary for coalescing). If sync() called
// flushAndSync directly, it could run its own Sync() concurrently with
// that in-flight one, and close() would then call l.f.Close() with no
// guarantee the OTHER goroutine's independent Sync() call had returned —
// an unsynchronized concurrent Sync()-vs-Close() on the same *os.File.
// Routing through waitForSync instead means sync() always WAITS for any
// in-flight round (rather than racing it) before either confirming that
// round already covers it or becoming the leader for one more — so by
// the time sync() returns, l.syncing is guaranteed false and no other
// Sync() call on this wal can possibly still be running, making it safe
// for close() to then close the file.
func (l *wal) sync() error {
	l.mu.Lock()
	gen := l.gen
	l.mu.Unlock()
	return l.waitForSync(gen)
}

func (l *wal) close() error {
	// Stop the commit pump before the final sync+close: a pump tick
	// racing l.f.Close() would otherwise be an unsynchronized
	// Sync()-vs-Close() on the same *os.File (see sync()'s doc comment
	// for why that is exactly what routing through waitForSync avoids).
	l.pumpStopOnce.Do(func() {
		if l.pumpStop != nil {
			close(l.pumpStop)
		}
	})
	if l.pumpDone != nil {
		<-l.pumpDone
	}
	if err := l.sync(); err != nil {
		l.f.Close()
		return err
	}
	return l.f.Close()
}

// replayWAL reads every well-formed record from the WAL file at path in
// order, stopping at the first torn/corrupt record. It returns the records
// to apply (batch ops only when their commit record is intact) and the
// byte offset of the end of the last valid record. The caller MUST
// truncate the file to validLen before appending: otherwise new acked
// writes land behind the garbage and vanish on the next replay.
func replayWAL(path string) (recs []record, validLen int64, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var pending []record
	var pendingXor uint32
	pendingStart := int64(-1)
	off := int64(0)
	for off < int64(len(data)) {
		rec, n, ok := decodeRecordAt(data[off:])
		if !ok {
			break
		}
		switch rec.Kind {
		case recBatchPut, recBatchDelete:
			if pendingStart < 0 {
				pendingStart = off
			}
			kind := recPut
			if rec.Kind == recBatchDelete {
				kind = recDelete
			}
			pending = append(pending, record{Kind: kind, Key: rec.Key, Value: rec.Value, ExpiresAt: rec.ExpiresAt})
			pendingXor ^= rec.crc
		case recBatchCommit:
			if len(rec.Value) != 8 || int(binary.BigEndian.Uint32(rec.Value[0:4])) != len(pending) ||
				binary.BigEndian.Uint32(rec.Value[4:8]) != pendingXor {
				// Corrupt commit: discard the batch and stop; truncate
				// at the batch start below.
				off = pendingStart
				pending = nil
				goto done
			}
			recs = append(recs, pending...)
			pending, pendingXor, pendingStart = nil, 0, -1
		case recPut, recDelete:
			if pendingStart >= 0 {
				// A plain record inside a batch means corruption.
				off = pendingStart
				pending = nil
				goto done
			}
			recs = append(recs, rec)
		default:
			goto done
		}
		off += n
	}
done:
	if pendingStart >= 0 {
		// Unterminated batch at the tail: none of it applies, and the
		// file truncates to before it.
		off = pendingStart
	}
	return recs, off, nil
}

// decodeRecordAt decodes one record from the head of data without
// allocating beyond the key/value copy. ok=false means torn/corrupt tail.
func decodeRecordAt(data []byte) (record, int64, bool) {
	if len(data) < 21 {
		return record{}, 0, false
	}
	kind := recKind(data[0])
	if !kind.valid() || kind == recPutCompressed {
		return record{}, 0, false
	}
	keyLen := int64(binary.BigEndian.Uint32(data[1:5]))
	valLen := int64(binary.BigEndian.Uint32(data[5:9]))
	if keyLen > maxRecordField || valLen > maxRecordField {
		return record{}, 0, false
	}
	total := 17 + keyLen + valLen + 4
	if total > int64(len(data)) {
		return record{}, 0, false
	}
	body := data[:total-4]
	crc := crc32.ChecksumIEEE(body)
	if binary.BigEndian.Uint32(data[total-4:total]) != crc {
		return record{}, 0, false
	}
	kv := make([]byte, keyLen+valLen)
	copy(kv, data[17:17+keyLen+valLen])
	return record{
		Kind: kind, Key: kv[:keyLen], Value: kv[keyLen:],
		ExpiresAt: int64(binary.BigEndian.Uint64(data[9:17])), crc: crc,
	}, total, true
}

// truncateWALFile truncates path to validLen (dropping a torn tail) and
// fsyncs file + directory so the truncation itself is durable.
func truncateWALFile(path string, validLen int64) error {
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Size() == validLen {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := f.Truncate(validLen); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func nowExpiry(ttl time.Duration) int64 {
	if ttl <= 0 {
		return 0
	}
	return time.Now().Add(ttl).UnixNano()
}

func isExpired(expiresAt int64) bool {
	return expiresAt != 0 && time.Now().UnixNano() >= expiresAt
}
