// Package extractor implements Velocity v2's "extractor" plugin: content
// extraction from raw bytes, ported from v1's pkg/extractor.
//
// Formats: plain text, Markdown, HTML, JSON, CSV (pure stdlib), plus PDF
// (via the pure-Go github.com/oarkflow/pdf/reader — deliberately NOT v1's
// os/exec-shells-out-to-pdftotext approach, which only works if that
// external binary happens to be installed), DOCX and XLSX (ZIP+XML via
// stdlib archive/zip + encoding/xml), and .eml/RFC 822 email (stdlib
// net/mail + mime/multipart, including nested multipart, attachment
// listing, and quoted-printable/base64 content-transfer-encoding
// decoding).
package extractor

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/oarkflow/velocity/v2/api"
)

// Plugin implements api.Plugin + api.ExtractorService. It is a stateless
// transform plugin — no storage dependency, Dependencies() returns nil.
type Plugin struct {
	maxInputBytes  int64
	maxOutputChars int
}

func NewPlugin() *Plugin { return &Plugin{} }

func (p *Plugin) Name() string           { return "extractor" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return nil }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	cfg := k.Config().Scoped("extractor")
	p.maxInputBytes = int64(cfg.Int("max_input_mb", 32)) << 20
	p.maxOutputChars = cfg.Int("max_output_chars", 4<<20)
	return k.Registry().Provide("extractor", p)
}
func (p *Plugin) limits() (int64, int) {
	in := p.maxInputBytes
	if in <= 0 {
		in = 32 << 20
	}
	out := p.maxOutputChars
	if out <= 0 {
		out = 4 << 20
	}
	return in, out
}

func (p *Plugin) Start(ctx context.Context) error { return nil }
func (p *Plugin) Stop(ctx context.Context) error  { return nil }
func (p *Plugin) Health() api.Health              { return api.Health{Status: "ok"} }

var _ api.Plugin = (*Plugin)(nil)
var _ api.ExtractorService = (*Plugin)(nil)

func normalizeMediaType(mt string) string {
	mt = strings.ToLower(strings.TrimSpace(mt))
	if idx := strings.Index(mt, ";"); idx >= 0 {
		mt = mt[:idx]
	}
	return strings.TrimSpace(mt)
}

func (p *Plugin) SupportedTypes(ctx context.Context) ([]string, error) {
	return []string{
		"text/plain", "text/markdown",
		"text/html", "application/xhtml+xml",
		"application/json",
		"text/csv",
		"application/pdf",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"message/rfc822",
	}, nil
}

func (p *Plugin) Extract(ctx context.Context, contentType string, r io.Reader) (api.ExtractedContent, error) {
	if err := ctx.Err(); err != nil {
		return api.ExtractedContent{}, err
	}
	maxIn, maxOut := p.limits()
	content, err := io.ReadAll(io.LimitReader(r, maxIn+1))
	if err == nil && int64(len(content)) > maxIn {
		return api.ExtractedContent{}, fmt.Errorf("extractor: input too large (max %d bytes)", maxIn)
	}
	if err != nil {
		return api.ExtractedContent{}, fmt.Errorf("extractor: read: %w", err)
	}
	if len(content) == 0 {
		return api.ExtractedContent{}, fmt.Errorf("extractor: empty content")
	}

	var result api.ExtractedContent
	var rerr error
	switch normalizeMediaType(contentType) {
	case "text/plain", "text/markdown":
		result = api.ExtractedContent{Text: string(content)}

	case "text/html", "application/xhtml+xml":
		result = api.ExtractedContent{Text: extractHTML(content)}

	case "application/json":
		result, rerr = extractJSON(content)

	case "text/csv":
		result, rerr = extractCSV(content)

	case "application/pdf":
		result, rerr = extractPDF(content)

	case "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
		result, rerr = extractDOCX(content)

	case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
		result, rerr = extractXLSX(content)

	case "message/rfc822":
		result, rerr = extractEML(content)

	default:
		return api.ExtractedContent{}, fmt.Errorf("extractor: unsupported media type %q", contentType)
	}
	if rerr != nil {
		return api.ExtractedContent{}, rerr
	}
	if len(result.Text) > maxOut {
		result.Text = result.Text[:maxOut]
		if result.Metadata == nil {
			result.Metadata = map[string]any{}
		}
		result.Metadata["truncated"] = true
	}
	return result, nil
}

// --- HTML ---

var (
	reScript = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	reStyle  = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`)
	reTags   = regexp.MustCompile(`<[^>]+>`)
	reSpaces = regexp.MustCompile(`\s{2,}`)
)

var htmlEntities = map[string]string{
	"&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": `"`,
	"&#39;": "'", "&apos;": "'", "&nbsp;": " ",
	"&ldquo;": `"`, "&rdquo;": `"`, "&lsquo;": "'", "&rsquo;": "'",
	"&mdash;": "-", "&ndash;": "-", "&hellip;": "...",
}

func htmlEntityDecode(s string) string {
	for entity, repl := range htmlEntities {
		s = strings.ReplaceAll(s, entity, repl)
	}
	return s
}

func extractHTML(content []byte) string {
	s := string(content)
	s = reScript.ReplaceAllString(s, " ")
	s = reStyle.ReplaceAllString(s, " ")
	s = reTags.ReplaceAllString(s, " ")
	s = htmlEntityDecode(s)
	s = reSpaces.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// --- JSON ---

func extractJSON(content []byte) (api.ExtractedContent, error) {
	var v any
	if err := json.Unmarshal(content, &v); err != nil {
		return api.ExtractedContent{}, fmt.Errorf("extractor/json: %w", err)
	}
	var sb strings.Builder
	nodes := 0
	var walk func(any, int)
	walk = func(v any, depth int) {
		nodes++
		if nodes > 100000 || depth > 64 || sb.Len() > 4<<20 {
			return
		}
		switch t := v.(type) {
		case string:
			sb.WriteString(t)
			sb.WriteByte(' ')
		case map[string]any:
			for _, vv := range t {
				walk(vv, depth+1)
			}
		case []any:
			for _, vv := range t {
				walk(vv, depth+1)
			}
		case float64, bool, nil:
			// numbers/bools/null contribute no extractable text
		}
	}
	walk(v, 0)
	meta := map[string]any{}
	if m, ok := v.(map[string]any); ok {
		meta = m
	}
	return api.ExtractedContent{Text: strings.TrimSpace(sb.String()), Metadata: meta}, nil
}

// --- CSV ---

func extractCSV(content []byte) (api.ExtractedContent, error) {
	rd := csv.NewReader(bytes.NewReader(content))
	rows, err := rd.ReadAll()
	if err != nil {
		return api.ExtractedContent{}, fmt.Errorf("extractor/csv: %w", err)
	}
	var sb strings.Builder
	for _, row := range rows {
		sb.WriteString(strings.Join(row, " "))
		sb.WriteByte('\n')
	}
	meta := map[string]any{"rows": len(rows)}
	if len(rows) > 0 {
		meta["columns"] = len(rows[0])
	}
	return api.ExtractedContent{Text: strings.TrimSpace(sb.String()), Metadata: meta}, nil
}

const (
	maxZipEntries      = 1000
	maxZipUncompressed = 128 << 20
	maxZipEntry        = 64 << 20
	maxZipRatio        = 100
)

func checkZip(zr *zip.Reader, inputLen int) error {
	if len(zr.File) > maxZipEntries {
		return fmt.Errorf("extractor: too many zip entries %d", len(zr.File))
	}
	var total uint64
	for _, f := range zr.File {
		if f.UncompressedSize64 > maxZipEntry {
			return fmt.Errorf("extractor: zip entry %q too large", f.Name)
		}
		total += f.UncompressedSize64
		if total > maxZipUncompressed {
			return fmt.Errorf("extractor: zip uncompressed size too large")
		}
		if f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > maxZipRatio && f.UncompressedSize64 > 1<<20 {
			return fmt.Errorf("extractor: zip entry %q compression ratio too high (zip bomb?)", f.Name)
		}
	}
	return nil
}
