package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// VBK2 format: AES-256-GCM encrypted + authenticated.
//
//	magic "VBK2" | nonce[12] | GCM(plaintext, AAD=magic)
//	plaintext: uint32 scopeLen | scope | record* | sentinel
//	record: uint32 keyLen | key | uint32 valLen | val | int64 expiryUnixNano
//
// Keys are derived from the configured secret with domain separation.
// Scope (export prefix, tenant-qualified) is inside the authenticated
// plaintext: Import/Restore enforce every record key is under scope.
// Legacy VBK1 (HMAC-only, plaintext) streams are still accepted for
// restore compatibility, with scope "" (full) — see decodeLegacy.
var magic = [4]byte{'V', 'B', 'K', '2'}
var legacyMagic = [4]byte{'V', 'B', 'K', '1'}

const sentinel = 0xFFFFFFFF
const maxChunk = 1 << 30

var (
	ErrTampered  = errors.New("backup: signature verification failed — stream is tampered, corrupted, or signed with a different key")
	ErrTruncated = errors.New("backup: stream truncated")
)

type record struct {
	key       []byte
	value     []byte
	expiresAt int64 // unix nano, 0 = none
}

func deriveKey(secret []byte, label string) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("velocity-backup-" + label))
	return h.Sum(nil)
}

func encode(w io.Writer, secret []byte, scope []byte, recs []record) error {
	var plain bytes.Buffer
	if err := writeChunk(&plain, scope); err != nil {
		return err
	}
	for _, r := range recs {
		if err := writeChunk(&plain, r.key); err != nil {
			return err
		}
		if err := writeChunk(&plain, r.value); err != nil {
			return err
		}
		var eb [8]byte
		binary.BigEndian.PutUint64(eb[:], uint64(r.expiresAt))
		plain.Write(eb[:])
	}
	var end [4]byte
	binary.BigEndian.PutUint32(end[:], sentinel)
	plain.Write(end[:])

	block, err := aes.NewCipher(deriveKey(secret, "enc"))
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nil, nonce, plain.Bytes(), magic[:])
	if _, err := w.Write(magic[:]); err != nil {
		return err
	}
	if _, err := w.Write(nonce); err != nil {
		return err
	}
	_, err = w.Write(sealed)
	return err
}

// decode returns (scope, records, error). Nothing is applied by callers
// unless decode fully succeeds: tamper/truncation/trailing bytes/
// duplicate keys/oversized lengths all reject before mutation.
func decode(r io.Reader, secret []byte) ([]byte, []record, error) {
	all, err := io.ReadAll(io.LimitReader(r, 1<<31))
	if err != nil {
		return nil, nil, err
	}
	if len(all) < 4 {
		return nil, nil, ErrTruncated
	}
	if bytes.Equal(all[:4], legacyMagic[:]) {
		return decodeLegacy(all, secret)
	}
	if !bytes.Equal(all[:4], magic[:]) {
		return nil, nil, fmt.Errorf("backup: bad magic header")
	}
	block, err := aes.NewCipher(deriveKey(secret, "enc"))
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	if len(all) < 4+gcm.NonceSize()+gcm.Overhead() {
		return nil, nil, ErrTruncated
	}
	plain, err := gcm.Open(nil, all[4:4+gcm.NonceSize()], all[4+gcm.NonceSize():], magic[:])
	if err != nil {
		return nil, nil, ErrTampered
	}
	buf := bytes.NewReader(plain)
	scope, err := readChunk(buf)
	if err != nil {
		return nil, nil, err
	}
	var recs []record
	seen := map[string]bool{}
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(buf, lenBuf[:]); err != nil {
			return nil, nil, ErrTruncated
		}
		keyLen := binary.BigEndian.Uint32(lenBuf[:])
		if keyLen == sentinel {
			break
		}
		if keyLen > maxChunk || int(keyLen) > buf.Len() {
			return nil, nil, ErrTampered
		}
		key := make([]byte, keyLen)
		if _, err := io.ReadFull(buf, key); err != nil {
			return nil, nil, ErrTruncated
		}
		val, err := readChunk(buf)
		if err != nil {
			return nil, nil, err
		}
		var eb [8]byte
		if _, err := io.ReadFull(buf, eb[:]); err != nil {
			return nil, nil, ErrTruncated
		}
		if seen[string(key)] {
			return nil, nil, fmt.Errorf("backup: duplicate key %q in stream", key)
		}
		seen[string(key)] = true
		recs = append(recs, record{key: key, value: val, expiresAt: int64(binary.BigEndian.Uint64(eb[:]))})
	}
	if buf.Len() != 0 {
		return nil, nil, fmt.Errorf("backup: trailing bytes after end sentinel")
	}
	return scope, recs, nil
}

func decodeLegacy(all, secret []byte) ([]byte, []record, error) {
	const tagLen = sha256.Size
	if len(all) < len(legacyMagic)+4+tagLen {
		return nil, nil, ErrTruncated
	}
	payload := all[:len(all)-tagLen]
	gotTag := all[len(all)-tagLen:]
	h := hmac.New(sha256.New, secret)
	h.Write(payload)
	if !hmac.Equal(gotTag, h.Sum(nil)) {
		return nil, nil, ErrTampered
	}
	buf := bytes.NewReader(payload[len(legacyMagic):])
	var recs []record
	seen := map[string]bool{}
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(buf, lenBuf[:]); err != nil {
			return nil, nil, ErrTruncated
		}
		keyLen := binary.BigEndian.Uint32(lenBuf[:])
		if keyLen == sentinel {
			break
		}
		if keyLen > maxChunk || int(keyLen) > buf.Len() {
			return nil, nil, ErrTampered
		}
		key := make([]byte, keyLen)
		if _, err := io.ReadFull(buf, key); err != nil {
			return nil, nil, ErrTruncated
		}
		val, err := readChunk(buf)
		if err != nil {
			return nil, nil, err
		}
		if seen[string(key)] {
			return nil, nil, fmt.Errorf("backup: duplicate key %q in stream", key)
		}
		seen[string(key)] = true
		recs = append(recs, record{key: key, value: val})
	}
	if buf.Len() != 0 {
		return nil, nil, fmt.Errorf("backup: trailing bytes after end sentinel")
	}
	return nil, recs, nil
}

func readChunk(buf *bytes.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(buf, lenBuf[:]); err != nil {
		return nil, ErrTruncated
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > maxChunk || int(n) > buf.Len() {
		return nil, ErrTampered
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(buf, b); err != nil {
		return nil, ErrTruncated
	}
	return b, nil
}

func writeChunk(buf *bytes.Buffer, b []byte) error {
	if len(b) > maxChunk {
		return fmt.Errorf("backup: chunk too large (%d bytes)", len(b))
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	buf.Write(lenBuf[:])
	buf.Write(b)
	return nil
}
