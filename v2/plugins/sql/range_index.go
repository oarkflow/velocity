package sql

// Range index entries: one per declared index, tuple-encoded so the
// leading column's value can be decoded during a bucket walk and tested
// against the bound in Go (the KV layer has prefix scans, not seeks, so
// a range walk examines the index bucket — still far cheaper than
// decoding every full row for selective predicates; WHERE is always
// re-evaluated on fetched rows).
//
// Encoding per value: tag byte + escaped payload + 0x00 0x00 terminator
// (payload 0x00 escaped as 0x00 0x01). Tags: n numeric (decimal text),
// s string, b blob, t bool, m time (RFC3339Nano), u uuid, j json text.

import (
	"context"
	"encoding/binary"
	"math"
	"strings"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func encodeRangeTuple(vals []any) string {
	var sb strings.Builder
	for _, v := range vals {
		sb.WriteString(encodeRangeValue(v))
	}
	return sb.String()
}

func encodeRangeValue(v any) string {
	var tag byte
	var payload string
	switch t := v.(type) {
	case bool:
		tag = 't'
		if t {
			payload = "1"
		} else {
			payload = "0"
		}
	case int64, int, int32, float64, float32, Decimal:
		tag = 'n'
		d, _ := toDecimal(v)
		payload = d.String()
	case string:
		tag = 's'
		payload = t
	case []byte:
		tag = 'b'
		payload = string(t)
	case time.Time:
		tag = 'm'
		payload = t.Format(time.RFC3339Nano)
	case UUID:
		tag = 'u'
		payload = t.String()
	case JSONValue:
		tag = 'j'
		payload = t.String()
	default:
		tag = 's'
		payload, _ = textForm(v)
	}
	return string(tag) + string(encodeSortableString(payload))
}

// decodeRangeTuple decodes n values from s, returning them and the
// remaining suffix (the pk).
func decodeRangeTuple(s string, n int) ([]any, string, bool) {
	vals := make([]any, 0, n)
	rest := s
	for i := 0; i < n; i++ {
		if len(rest) < 1 {
			return nil, "", false
		}
		tag := rest[0]
		payload, consumed, ok := decodeSortableString(rest[1:])
		if !ok {
			return nil, "", false
		}
		rest = rest[1+consumed:]
		switch tag {
		case 'n':
			d, err := ParseDecimal(payload)
			if err != nil {
				return nil, "", false
			}
			vals = append(vals, d)
		case 's':
			vals = append(vals, payload)
		case 'b':
			vals = append(vals, []byte(payload))
		case 't':
			vals = append(vals, payload == "1")
		case 'm':
			tm, err := parseTime(payload)
			if err != nil {
				return nil, "", false
			}
			vals = append(vals, tm)
		case 'u':
			u, err := ParseUUID(payload)
			if err != nil {
				return nil, "", false
			}
			vals = append(vals, u)
		case 'j':
			jv, err := ParseJSONValue(payload)
			if err != nil {
				return nil, "", false
			}
			vals = append(vals, jv)
		default:
			return nil, "", false
		}
	}
	return vals, rest, true
}

// rangeLookupPKs walks the range bucket for plan's index and returns PKs
// whose leading-column value satisfies the bound.
func rangeLookupPKs(ctx context.Context, kv api.KVService, schema *Schema, plan *indexPlan) ([]string, error) {
	prefix := rangeIdxPrefix(schema.Table, plan.idx.Name)
	var pks []string
	err := scanKeysPrefix(ctx, kv, prefix, func(k string) (bool, error) {
		suffix := strings.TrimPrefix(k, prefix)
		vals, pk, ok := decodeRangeTuple(suffix, len(plan.idx.Columns))
		if !ok || len(vals) == 0 {
			return true, nil
		}
		if rangeMatches(vals[0], plan.rangeOp, plan.rangeVal) {
			pks = append(pks, pk)
		}
		return true, nil
	})
	return pks, err
}

func rangeMatches(v any, op string, bound any) bool {
	if op == "like" {
		s, ok := v.(string)
		if !ok {
			if txt, ok2 := textForm(v); ok2 {
				s = txt
			} else {
				return false
			}
		}
		prefix, _ := bound.(string)
		return strings.HasPrefix(foldASCII(s), foldASCII(prefix))
	}
	cmp, known := compareValues(v, bound)
	if !known {
		return false
	}
	switch op {
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	}
	return false
}

// ---- sortable encodings (kept: parity-tested primitives) ----

func encodeSortableFloat(f float64) []byte {
	bits := math.Float64bits(f)
	if bits&(1<<63) != 0 {
		bits = ^bits
	} else {
		bits ^= 1 << 63
	}
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, bits)
	return buf
}

func decodeSortableFloat(buf []byte) float64 {
	bits := binary.BigEndian.Uint64(buf)
	if bits&(1<<63) != 0 {
		bits ^= 1 << 63
	} else {
		bits = ^bits
	}
	return math.Float64frombits(bits)
}

func encodeSortableString(s string) []byte {
	buf := make([]byte, 0, len(s)+2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x00 {
			buf = append(buf, 0x00, 0x01)
		} else {
			buf = append(buf, c)
		}
	}
	return append(buf, 0x00, 0x00)
}

func decodeSortableString(buf string) (string, int, bool) {
	out, n, ok := decodeSortableStringRaw([]byte(buf))
	if !ok {
		return "", 0, false
	}
	return string(out), n, true
}

func decodeSortableStringRaw(buf []byte) (out []byte, consumed int, ok bool) {
	i := 0
	for i < len(buf) {
		if buf[i] == 0x00 {
			if i+1 >= len(buf) {
				return nil, 0, false
			}
			switch buf[i+1] {
			case 0x00:
				return out, i + 2, true
			case 0x01:
				out = append(out, 0x00)
				i += 2
				continue
			default:
				return nil, 0, false
			}
		}
		out = append(out, buf[i])
		i++
	}
	return nil, 0, false
}

const (
	rangeTagNumber = 'n'
	rangeTagString = 's'
)

// decodeRangeEntry decodes a legacy single-value range entry suffix
// ('n'+sortable float / 's'+sortable string, then pk). Retained for the
// parity tests of the encoding primitives.
func decodeRangeEntry(suffix string) (value any, pk string, ok bool) {
	if len(suffix) < 1 {
		return nil, "", false
	}
	switch suffix[0] {
	case 'n':
		if len(suffix) < 9 {
			return nil, "", false
		}
		return decodeSortableNumber(suffix[1:9]), suffix[9:], true
	case 's':
		rest := suffix[1:]
		s, n, decOK := decodeSortableString(rest)
		if !decOK {
			return nil, "", false
		}
		return s, rest[n:], true
	}
	return nil, "", false
}

func decodeRangeEntryPrefix(suffix []byte) (value any, pk string, ok bool) {
	return decodeRangeEntry(string(suffix))
}

func decodeSortableNumber(b string) float64 {
	bits := uint64(0)
	for i := 0; i < 8 && i < len(b); i++ {
		bits = bits<<8 | uint64(b[i])
	}
	if bits&(1<<63) != 0 {
		bits ^= 1 << 63
	} else {
		bits = ^bits
	}
	return math.Float64frombits(bits)
}
