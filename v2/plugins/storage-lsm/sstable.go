package lsm

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// sstableMagic is written at the very end of every SSTable file so
// openSSTable can sanity-check it opened a real SSTable rather than a
// truncated/garbage file.
const sstableMagic uint64 = 0x53535441424C4531 // "SSTABLE1" in hex-ish ASCII

// flushEntry is one record destined for a new SSTable, in the sorted order
// buildSSTable expects.
type flushEntry struct {
	key       string
	value     []byte
	kind      recKind
	expiresAt int64
}

// sstIndexEntry is what an SSTable's in-memory index (loaded fully into
// memory by openSSTable — see the package doc in engine.go for why this
// isn't a truly sparse, page-granular index like v1's) records per key:
// where its record starts in the data section, and enough of the record's
// own header (kind, expiry) to answer tombstone/expiry questions without a
// disk read.
type sstIndexEntry struct {
	offset    int64
	kind      recKind
	expiresAt int64
}

// sstable is one immutable, sorted, on-disk table: a data section of
// length-prefixed records (the same format as WAL records, see wal.go's
// writeRecord/readRecord), followed by a full key index and a Bloom
// filter, followed by a fixed-size footer. seq is the monotonically
// increasing sequence number embedded in the filename
// ("sstable-<seq>.sst"); Get/Scan always prefer the highest-seq table
// among any that contain a key, since that is always the most recent
// write. level is bookkeeping only.
//
// The file stays open for the table's lifetime and values are fetched with
// pread (ReadAt), so a lookup costs one syscall instead of open+seek+close.
// Tables are reference counted: the engine holds one reference while the
// table is live, and lazy Scan iterators hold their own, so a compaction
// can retire a table without yanking its file out from under a reader.
type sstable struct {
	path    string
	seq     int64
	level   int
	index   map[string]sstIndexEntry
	keys    []string // sorted ascending; same key set as index
	bloom   *bloomFilter
	f       *os.File
	size    int64
	dataEnd int64 // end of the record section (== start of the index)

	refs     atomic.Int32
	obsolete atomic.Bool

	// Block cache: bounded LRU-ish (FIFO eviction) of decompressed
	// values by offset. Caps: 1024 entries / 16MiB.
	cacheMu    sync.Mutex
	cache      map[int64][]byte
	cacheOrder []int64
	cacheBytes int64
}

const (
	blockCacheMaxEntries = 1024
	blockCacheMaxBytes   = 16 << 20
	compressMinBytes     = 1024
)

func (s *sstable) cacheGet(off int64) ([]byte, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	v, ok := s.cache[off]
	if !ok {
		return nil, false
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, true
}

func (s *sstable) cachePut(off int64, v []byte) {
	if len(v) > blockCacheMaxBytes {
		return
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cache == nil {
		s.cache = make(map[int64][]byte)
	}
	if old, ok := s.cache[off]; ok {
		s.cacheBytes -= int64(len(old))
	} else {
		s.cacheOrder = append(s.cacheOrder, off)
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	s.cache[off] = cp
	s.cacheBytes += int64(len(cp))
	for len(s.cacheOrder) > blockCacheMaxEntries || s.cacheBytes > blockCacheMaxBytes {
		evict := s.cacheOrder[0]
		s.cacheOrder = s.cacheOrder[1:]
		if old, ok := s.cache[evict]; ok {
			s.cacheBytes -= int64(len(old))
			delete(s.cache, evict)
		}
	}
}

func (s *sstable) ref() { s.refs.Add(1) }

// unref drops one reference; the last one closes the file and, if the
// table was retired by a compaction, deletes it from disk.
func (s *sstable) unref() {
	if s.refs.Add(-1) != 0 {
		return
	}
	if s.f != nil {
		s.f.Close()
	}
	if s.obsolete.Load() {
		if err := os.Remove(s.path); err == nil {
			_ = syncDir(filepath.Dir(s.path))
		}
	}
}

// retire marks the table as superseded and releases the engine's own
// reference.
func (s *sstable) retire() {
	s.obsolete.Store(true)
	s.unref()
}

// keyRange returns the half-open [lo,hi) positions in s.keys of every key
// with the given prefix.
func (s *sstable) keyRange(prefix string) (lo, hi int) {
	lo = sort.SearchStrings(s.keys, prefix)
	if upper, ok := prefixUpperBound(prefix); ok {
		hi = sort.SearchStrings(s.keys, upper)
	} else {
		hi = len(s.keys)
	}
	if hi < lo {
		hi = lo
	}
	return lo, hi
}

func recordEncodedLen(r record) int64 {
	return int64(1+4+4+8+len(r.Key)+len(r.Value)) + 4 // header + key + value + trailing crc32
}

// sstWriter streams sorted records into a new SSTable file. Entries must
// be added in ascending key order.
type sstWriter struct {
	f      *os.File
	w      *bufio.Writer
	offset int64
	bloom  *bloomFilter
	idx    []sstIndexEntry
	keys   []string
	hdr    [21]byte // writeRecord (17) + index-entry encode (21) scratch; see writeRecord's doc
	err    error
}

func newSSTWriter(path string, expected int) (*sstWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &sstWriter{
		f:     f,
		w:     bufio.NewWriterSize(f, 256<<10),
		bloom: newBloomFilter(expected, 0.01),
		idx:   make([]sstIndexEntry, 0, expected),
		keys:  make([]string, 0, expected),
	}, nil
}

func (sw *sstWriter) add(key string, value []byte, kind recKind, expiresAt int64) error {
	if sw.err != nil {
		return sw.err
	}
	// stringAsBytes: no per-record string->[]byte copy — writeRecord and
	// bloom.add only read the bytes (see its doc comment).
	// Compression basics: large plain values are gzipped when that
	// actually shrinks them; kind records the encoding per record.
	if kind == recPut && len(value) >= compressMinBytes {
		var buf bytes.Buffer
		gw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if _, err := gw.Write(value); err == nil && gw.Close() == nil && buf.Len() < len(value) {
			kind = recPutCompressed
			value = buf.Bytes()
		}
	}
	r := record{Kind: kind, Key: stringAsBytes(key), Value: value, ExpiresAt: expiresAt}
	if _, err := writeRecord(sw.w, sw.hdr[:], r); err != nil {
		sw.err = err
		return err
	}
	sw.keys = append(sw.keys, key)
	sw.idx = append(sw.idx, sstIndexEntry{offset: sw.offset, kind: kind, expiresAt: expiresAt})
	sw.bloom.add(r.Key)
	sw.offset += recordEncodedLen(r)
	return nil
}

func (sw *sstWriter) abort() {
	sw.f.Close()
}

// finish writes index, bloom and footer, fsyncs and closes the file. It
// returns the table's in-memory form (without an open read handle — see
// attach) so a freshly written table never has to be re-parsed from disk.
func (sw *sstWriter) finish() (*sstable, error) {
	if sw.err != nil {
		sw.f.Close()
		return nil, sw.err
	}
	indexStart := sw.offset
	offset := sw.offset
	hdr := sw.hdr[:21] // reused scratch; a loop-local array would heap-escape per Write
	for i, k := range sw.keys {
		ie := sw.idx[i]
		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(k)))
		binary.BigEndian.PutUint64(hdr[4:12], uint64(ie.offset))
		hdr[12] = byte(ie.kind)
		binary.BigEndian.PutUint64(hdr[13:21], uint64(ie.expiresAt))
		if _, err := sw.w.Write(hdr); err != nil {
			sw.f.Close()
			return nil, err
		}
		if _, err := sw.w.WriteString(k); err != nil {
			sw.f.Close()
			return nil, err
		}
		offset += int64(len(hdr) + len(k))
	}

	bloomStart := offset
	bloomBytes := sw.bloom.encode()
	if _, err := sw.w.Write(bloomBytes); err != nil {
		sw.f.Close()
		return nil, err
	}
	offset += int64(len(bloomBytes))

	footer := make([]byte, 32)
	binary.BigEndian.PutUint64(footer[0:8], uint64(indexStart))
	binary.BigEndian.PutUint64(footer[8:16], uint64(bloomStart))
	binary.BigEndian.PutUint64(footer[16:24], uint64(len(sw.keys)))
	binary.BigEndian.PutUint64(footer[24:32], sstableMagic)
	if _, err := sw.w.Write(footer); err != nil {
		sw.f.Close()
		return nil, err
	}
	offset += 32

	if err := sw.w.Flush(); err != nil {
		sw.f.Close()
		return nil, err
	}
	if err := sw.f.Sync(); err != nil {
		sw.f.Close()
		return nil, err
	}
	if err := sw.f.Close(); err != nil {
		return nil, err
	}

	index := make(map[string]sstIndexEntry, len(sw.keys))
	for i, k := range sw.keys {
		index[k] = sw.idx[i]
	}
	return &sstable{index: index, keys: sw.keys, bloom: sw.bloom, size: offset, dataEnd: indexStart}, nil
}

// attach opens the finished table at its final path for reading and gives
// it its identity. The caller owns the single initial reference.
func (s *sstable) attach(path string, seq int64, level int) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	s.f, s.path, s.seq, s.level = f, path, seq, level
	s.refs.Store(1)
	return nil
}

// buildSSTable writes entries (already sorted ascending by key) to path,
// fsyncs, and closes, returning the in-memory table (not yet attached).
// The caller is responsible for writing to a .tmp path and atomically
// renaming into place, then calling attach on the final path.
func buildSSTable(path string, entries []flushEntry) (*sstable, error) {
	sw, err := newSSTWriter(path, len(entries))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := sw.add(e.key, e.value, e.kind, e.expiresAt); err != nil {
			sw.abort()
			return nil, err
		}
	}
	return sw.finish()
}

// openSSTable loads an existing SSTable's footer, index, and Bloom filter
// fully into memory (see the package doc note on this being a full, not
// sparse, index), leaving the data section to be read from disk on demand
// per key via readValueAt.
func openSSTable(path string, seq int64, level int) (*sstable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	if size < 32 {
		return nil, fmt.Errorf("lsm: sstable %s too small to contain a valid footer", path)
	}

	footer := make([]byte, 32)
	if _, err := f.ReadAt(footer, size-32); err != nil {
		return nil, err
	}
	indexStart := int64(binary.BigEndian.Uint64(footer[0:8]))
	bloomStart := int64(binary.BigEndian.Uint64(footer[8:16]))
	count := binary.BigEndian.Uint64(footer[16:24])
	magic := binary.BigEndian.Uint64(footer[24:32])
	if magic != sstableMagic {
		return nil, fmt.Errorf("lsm: sstable %s has bad magic (corrupt or not an sstable)", path)
	}

	if indexStart < 0 || bloomStart < indexStart || bloomStart > size-32 || count > uint64(size) {
		return nil, fmt.Errorf("lsm: sstable %s has corrupt footer offsets/count", path)
	}
	indexBuf := make([]byte, bloomStart-indexStart)
	if _, err := f.ReadAt(indexBuf, indexStart); err != nil {
		return nil, err
	}
	bloomBuf := make([]byte, (size-32)-bloomStart)
	if _, err := f.ReadAt(bloomBuf, bloomStart); err != nil {
		return nil, err
	}
	bf, err := decodeBloomFilter(bloomBuf)
	if err != nil {
		return nil, err
	}

	index := make(map[string]sstIndexEntry, count)
	keys := make([]string, 0, count)
	pos := 0
	for pos < len(indexBuf) {
		if pos+21 > len(indexBuf) {
			return nil, fmt.Errorf("lsm: sstable %s index truncated", path)
		}
		klen := int(binary.BigEndian.Uint32(indexBuf[pos : pos+4]))
		off := int64(binary.BigEndian.Uint64(indexBuf[pos+4 : pos+12]))
		kind := recKind(indexBuf[pos+12])
		expiresAt := int64(binary.BigEndian.Uint64(indexBuf[pos+13 : pos+21]))
		pos += 21
		if klen > maxRecordField || pos+klen > len(indexBuf) {
			return nil, fmt.Errorf("lsm: sstable %s index entry corrupt", path)
		}
		if !kind.valid() || kind == recBatchCommit || kind == recBatchPut || kind == recBatchDelete {
			return nil, fmt.Errorf("lsm: sstable %s index has invalid kind %d", path, kind)
		}
		if off < 0 || off >= indexStart && count > 0 {
			return nil, fmt.Errorf("lsm: sstable %s index offset out of range", path)
		}
		key := string(indexBuf[pos : pos+klen])
		pos += klen
		if _, dup := index[key]; dup {
			return nil, fmt.Errorf("lsm: sstable %s has duplicate key in index", path)
		}
		if len(keys) > 0 && key <= keys[len(keys)-1] {
			return nil, fmt.Errorf("lsm: sstable %s index keys not strictly sorted", path)
		}
		index[key] = sstIndexEntry{offset: off, kind: kind, expiresAt: expiresAt}
		keys = append(keys, key)
	}
	if uint64(len(keys)) != count {
		return nil, fmt.Errorf("lsm: sstable %s index count %d != footer count %d", path, len(keys), count)
	}

	ok = true
	st := &sstable{path: path, seq: seq, level: level, index: index, keys: keys, bloom: bf, f: f, size: size, dataEnd: indexStart}
	st.refs.Store(1)
	return st, nil
}

// readScratchPool recycles the speculative-read buffer used by readValueAt /
// readValueInto.
//
// A `var first [512]byte` local cannot stay on the stack: its slice is passed
// to os.File.ReadAt, which routes through the io.ReaderAt interface, so the
// compiler must assume it escapes and heap-allocates 512 bytes on EVERY point
// lookup. Hoisting the buffer onto the sstable instead would fix the
// allocation but introduce a data race — readValueAt is also reached from
// Scan's lazy iterator, which runs after the engine lock is released, so two
// concurrent scans would share one buffer. A pool is per-goroutine-safe and
// keeps the read path allocation-free after warmup.
var readScratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 512)
		return &b
	},
}

func getScratch() *[]byte {
	// Stored as *[]byte (not *[512]byte) so the pool hands out a slice header
	// the caller can pass to ReadAt without further conversion.
	if p, ok := readScratchPool.Get().(*[]byte); ok {
		return p
	}
	b := make([]byte, 512)
	return &b
}

func putScratch(p *[]byte) {
	if p != nil {
		readScratchPool.Put(p)
	}
}

// readValueAt fetches the record at offset with pread — typically a single
// syscall (the first read speculatively grabs 512 bytes, enough for small
// records) — and verifies its checksum.
// readValueFor reads and verifies the record at ie.offset: checksum,
// key, kind, and expiry must match the index entry, and the record must
// lie inside the data section. A mismatch is corruption, reported loudly
// instead of returning another key's bytes.
func (s *sstable) readValueFor(key string, ie sstIndexEntry) ([]byte, error) {
	if v, ok := s.cacheGet(ie.offset); ok {
		return v, nil
	}
	v, err := s.readRecordVerified(key, ie)
	if err != nil {
		return nil, err
	}
	s.cachePut(ie.offset, v)
	return v, nil
}

func (s *sstable) readValueIntoFor(key string, ie sstIndexEntry, dst []byte) ([]byte, error) {
	// Cache hit: copy out under the cache lock, no allocation.
	s.cacheMu.Lock()
	if v, ok := s.cache[ie.offset]; ok {
		out := append(dst[:0], v...)
		s.cacheMu.Unlock()
		return out, nil
	}
	s.cacheMu.Unlock()
	if ie.kind == recPutCompressed {
		v, err := s.readValueFor(key, ie)
		if err != nil {
			return dst[:0], err
		}
		return append(dst[:0], v...), nil
	}
	// Fast path: pooled speculative read, verified in place, value copied
	// straight into dst — zero allocations for small records.
	firstp := getScratch()
	defer putScratch(firstp)
	first := *firstp
	n, err := s.f.ReadAt(first[:], ie.offset)
	if n < 17 {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return dst[:0], err
	}
	kind := recKind(first[0])
	klen := int(binary.BigEndian.Uint32(first[1:5]))
	vlen := int(binary.BigEndian.Uint32(first[5:9]))
	expiresAt := int64(binary.BigEndian.Uint64(first[9:17]))
	total := 17 + klen + vlen + 4
	if total > n || ie.offset+int64(total) > s.dataEnd {
		v, err := s.readValueFor(key, ie)
		if err != nil {
			return dst[:0], err
		}
		return append(dst[:0], v...), nil
	}
	rec := first[:total]
	if binary.BigEndian.Uint32(rec[total-4:]) != crc32.ChecksumIEEE(rec[:total-4]) {
		return dst[:0], errors.New("lsm: sstable record checksum mismatch")
	}
	if string(rec[17:17+klen]) != key || kind != ie.kind || expiresAt != ie.expiresAt {
		return dst[:0], errors.New("lsm: sstable record does not match index entry (corrupt)")
	}
	out := append(dst[:0], rec[17+klen:17+klen+vlen]...)
	s.cachePut(ie.offset, out)
	return out, nil
}

func (s *sstable) readRecordVerified(key string, ie sstIndexEntry) ([]byte, error) {
	if ie.offset < 0 || ie.offset >= s.dataEnd {
		return nil, fmt.Errorf("lsm: sstable record offset %d out of data section", ie.offset)
	}
	hdr := make([]byte, 17)
	if _, err := s.f.ReadAt(hdr, ie.offset); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	kind := recKind(hdr[0])
	klen := int64(binary.BigEndian.Uint32(hdr[1:5]))
	vlen := int64(binary.BigEndian.Uint32(hdr[5:9]))
	expiresAt := int64(binary.BigEndian.Uint64(hdr[9:17]))
	if !kind.valid() || klen > maxRecordField || vlen > maxRecordField {
		return nil, errors.New("lsm: sstable record header corrupt")
	}
	total := 17 + klen + vlen + 4
	if ie.offset+total > s.dataEnd {
		return nil, errors.New("lsm: sstable record overruns data section")
	}
	rec := make([]byte, total)
	if _, err := s.f.ReadAt(rec, ie.offset); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	if binary.BigEndian.Uint32(rec[total-4:]) != crc32.ChecksumIEEE(rec[:total-4]) {
		return nil, errors.New("lsm: sstable record checksum mismatch")
	}
	if string(rec[17:17+klen]) != key || kind != ie.kind || expiresAt != ie.expiresAt {
		return nil, errors.New("lsm: sstable record does not match index entry (corrupt)")
	}
	raw := rec[17+klen : 17+klen+vlen]
	if kind == recPutCompressed {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("lsm: decompress sstable value: %w", err)
		}
		out, err := io.ReadAll(gr)
		if err != nil {
			return nil, fmt.Errorf("lsm: decompress sstable value: %w", err)
		}
		return out, nil
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

func (s *sstable) readValueAt(offset int64) ([]byte, error) {
	firstp := getScratch()
	defer putScratch(firstp)
	first := *firstp
	n, err := s.f.ReadAt(first[:], offset)
	if n < 17 {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	klen := int(binary.BigEndian.Uint32(first[1:5]))
	vlen := int(binary.BigEndian.Uint32(first[5:9]))
	total := 17 + klen + vlen + 4
	var rec []byte
	if total <= n {
		rec = first[:total]
	} else {
		rec = make([]byte, total)
		copy(rec, first[:n])
		if _, err := s.f.ReadAt(rec[n:], offset+int64(n)); err != nil {
			return nil, io.ErrUnexpectedEOF
		}
	}
	if binary.BigEndian.Uint32(rec[total-4:]) != crc32.ChecksumIEEE(rec[:total-4]) {
		return nil, errors.New("lsm: sstable record checksum mismatch")
	}
	out := make([]byte, vlen)
	copy(out, rec[17+klen:17+klen+vlen])
	return out, nil
}

// readValueInto is readValueAt writing into the caller's buffer, so the
// buffer-reusing read path (api.BufferGetter) does not allocate a value-sized
// slice per lookup. The checksum is still verified over the record as read
// from disk, before the value is exposed.
func (s *sstable) readValueInto(offset int64, dst []byte) ([]byte, error) {
	firstp := getScratch()
	defer putScratch(firstp)
	first := *firstp
	n, err := s.f.ReadAt(first[:], offset)
	if n < 17 {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return dst, err
	}
	klen := int(binary.BigEndian.Uint32(first[1:5]))
	vlen := int(binary.BigEndian.Uint32(first[5:9]))
	total := 17 + klen + vlen + 4
	var rec []byte
	if total <= n {
		rec = first[:total]
	} else {
		rec = make([]byte, total)
		copy(rec, first[:n])
		if _, err := s.f.ReadAt(rec[n:], offset+int64(n)); err != nil {
			return dst, io.ErrUnexpectedEOF
		}
	}
	if binary.BigEndian.Uint32(rec[total-4:]) != crc32.ChecksumIEEE(rec[:total-4]) {
		return dst, errors.New("lsm: sstable record checksum mismatch")
	}
	return append(dst[:0], rec[17+klen:17+klen+vlen]...), nil
}

// get looks up key, consulting the Bloom filter first. bloomSkipped is
// true when the Bloom filter alone was enough to prove key is absent
// (used by the engine to count avoided disk reads).
func (s *sstable) get(key string) (value []byte, kind recKind, expiresAt int64, found bool, bloomSkipped bool, err error) {
	if s.bloom != nil && !s.bloom.mayContainString(key) {
		return nil, 0, 0, false, true, nil
	}
	ie, ok := s.index[key]
	if !ok {
		return nil, 0, 0, false, false, nil
	}
	if ie.kind == recDelete {
		return nil, recDelete, ie.expiresAt, true, false, nil
	}
	v, err := s.readValueFor(key, ie)
	if err != nil {
		return nil, 0, 0, false, false, err
	}
	return v, ie.kind, ie.expiresAt, true, false, nil
}

// sstCursor streams a table's records in key order with large sequential
// reads (used by compaction instead of one random read per value).
type sstCursor struct {
	st  *sstable
	r   *bufio.Reader
	cur record
	ok  bool
	err error
	sc  recordScratch // decode scratch: one per cursor, not per record
}

func newSSTCursor(st *sstable) *sstCursor {
	c := &sstCursor{st: st, r: bufio.NewReaderSize(io.NewSectionReader(st.f, 0, st.dataEnd), 256<<10)}
	c.advance()
	return c
}

func (c *sstCursor) advance() {
	rec, err := readRecord(c.r, &c.sc)
	if err != nil {
		c.ok = false
		if err != io.EOF {
			c.err = err
		}
		return
	}
	c.cur, c.ok = rec, true
}

// mergeSSTables streams a k-way merge of inputs (any keys appearing in
// several resolve to the highest-seq input, i.e. the most recent write)
// into a new table at outPath. When dropTombstones is true — only safe
// when inputs include the oldest table on disk, so nothing older remains
// for a tombstone/expired entry to shadow — deleted and expired entries
// are omitted; otherwise they are carried through unchanged. Returns the
// merged table (not yet attached) and its record count; the table is nil
// when nothing survived.
func mergeSSTables(inputs []*sstable, outPath string, dropTombstones bool) (*sstable, int64, error) {
	total := 0
	curs := make([]*sstCursor, len(inputs))
	for i, st := range inputs {
		total += len(st.keys)
		curs[i] = newSSTCursor(st)
	}
	sw, err := newSSTWriter(outPath, total)
	if err != nil {
		return nil, 0, err
	}
	var n int64
	// Keys are compared as raw bytes, never converted to string. The old
	// string(c.cur.Key) in the min-scan and the equality checks allocated once
	// per record per cursor — 21.5M allocations on a merge of 10.6M records,
	// each discarded immediately. bytes.Compare/bytes.Equal read the same
	// bytes for free.
	//
	// The key string handed to sw.add is an unsafe alias of the WINNING
	// cursor's key. That is safe because sw.add only reads it (via
	// stringAsBytes, for writeRecord and bloom.add) before returning, and no
	// cursor is advanced until after it has. rec.Key is freshly allocated per
	// record by readRecord, so the alias is not shared with anything mutable.
	for {
		var min []byte
		have := false
		for _, c := range curs {
			if c.err != nil {
				sw.abort()
				return nil, 0, c.err
			}
			if c.ok {
				if k := c.cur.Key; !have || bytes.Compare(k, min) < 0 {
					min, have = k, true
				}
			}
		}
		if !have {
			break
		}
		var best *sstCursor
		for _, c := range curs {
			if c.ok && bytes.Equal(c.cur.Key, min) {
				if best == nil || c.st.seq > best.st.seq {
					best = c
				}
			}
		}
		rec := best.cur
		for _, c := range curs {
			if c.ok && bytes.Equal(c.cur.Key, min) {
				c.advance()
			}
		}
		if dropTombstones && (rec.Kind == recDelete || isExpired(rec.ExpiresAt)) {
			continue
		}
		// Re-derive the key from the surviving winner: any cursor advanced
		// above may have overwritten the buffer min aliased.
		// Copy the key: an unsafe alias would pin the record's whole
		// key+value backing array in the merged index.
		key := string(rec.Key)
		if err := sw.add(key, rec.Value, rec.Kind, rec.ExpiresAt); err != nil {
			sw.abort()
			return nil, 0, err
		}
		n++
	}
	if n == 0 {
		sw.abort()
		os.Remove(outPath)
		return nil, 0, nil
	}
	st, err := sw.finish()
	if err != nil {
		return nil, 0, err
	}
	return st, n, nil
}

// sstableFileName returns the canonical filename for sequence seq. The
// zero-padded decimal encoding keeps a plain lexicographic directory
// listing in sequence order too, which is convenient for debugging even
// though loadSSTables sorts numerically regardless.
func sstableFileName(dir string, seq int64) string {
	return filepath.Join(dir, fmt.Sprintf("sstable-%020d.sst", seq))
}

// parseSSTableSeq extracts the sequence number from a filename produced by
// sstableFileName, or ok=false if base doesn't match that pattern (e.g. a
// leftover ".tmp" file from an interrupted flush/compaction, which
// loadSSTables must never pick up as a real table).
func parseSSTableSeq(base string) (seq int64, ok bool) {
	const prefix, ext = "sstable-", ".sst"
	if !strings.HasPrefix(base, prefix) || !strings.HasSuffix(base, ext) {
		return 0, false
	}
	digits := base[len(prefix) : len(base)-len(ext)]
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
