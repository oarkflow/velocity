package extractor

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestSecurity_XLSXCellColumnCap(t *testing.T) {
	if col := columnFromRef("ZZZZZZ1"); col <= 16383 {
		t.Fatalf("columnFromRef(ZZZZZZ1)=%d, want >16383 so caller rejects", col)
	}
}

func TestSecurity_ZipBombRatioRefused(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("big.txt")
	w.Write([]byte(strings.Repeat("A", 4<<20)))
	zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkZip(zr, buf.Len()); err == nil {
		t.Fatal("high-ratio zip entry should be refused")
	}
}
