// Package s3auth implements AWS Signature Version 4 request verification,
// ported faithfully from v1's pkg/s3/auth.go (canonical-request
// construction, signing-key derivation, presigned-URL parsing) — this is
// exactly the kind of proven-correct cryptographic/string-canonicalization
// logic that must not be reinvented sloppily.
//
// Unlike v1, this package holds no credential store: it is a pure
// verification library. Verify takes the accessKey/secretKey pair the
// caller already resolved (e.g. from plugin config) and checks the
// request's signature against it. A caller supporting multiple access
// keys should look up the secret for the request's parsed AccessKeyID
// before calling Verify and reject unknown access keys itself.
package s3auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const sigV4Algorithm = "AWS4-HMAC-SHA256"

// Parsed represents parsed SigV4 authorization data, from either the
// Authorization header or a presigned URL's query parameters.
type Parsed struct {
	AccessKeyID   string
	Date          string
	Region        string
	Service       string
	SignedHeaders []string
	Signature     string
	IsPresigned   bool
}

// ParseAuthorization parses the Authorization header for SigV4.
func ParseAuthorization(authHeader string) (*Parsed, error) {
	if !strings.HasPrefix(authHeader, sigV4Algorithm+" ") {
		return nil, fmt.Errorf("s3auth: unsupported authorization algorithm")
	}
	parts := strings.TrimPrefix(authHeader, sigV4Algorithm+" ")

	parsed := &Parsed{}
	for _, part := range strings.Split(parts, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, "Credential="):
			credParts := strings.Split(strings.TrimPrefix(part, "Credential="), "/")
			if len(credParts) < 4 {
				return nil, fmt.Errorf("s3auth: invalid credential format")
			}
			parsed.AccessKeyID = credParts[0]
			parsed.Date = credParts[1]
			parsed.Region = credParts[2]
			parsed.Service = credParts[3]
		case strings.HasPrefix(part, "SignedHeaders="):
			parsed.SignedHeaders = strings.Split(strings.TrimPrefix(part, "SignedHeaders="), ";")
		case strings.HasPrefix(part, "Signature="):
			parsed.Signature = strings.TrimPrefix(part, "Signature=")
		}
	}
	if parsed.AccessKeyID == "" || parsed.Signature == "" {
		return nil, fmt.Errorf("s3auth: incomplete authorization header")
	}
	return parsed, nil
}

// ParsePresignedURL parses presigned URL query parameters.
func ParsePresignedURL(query url.Values) (*Parsed, error) {
	if algorithm := query.Get("X-Amz-Algorithm"); algorithm != sigV4Algorithm {
		return nil, fmt.Errorf("s3auth: unsupported algorithm: %s", algorithm)
	}
	credParts := strings.Split(query.Get("X-Amz-Credential"), "/")
	if len(credParts) < 4 {
		return nil, fmt.Errorf("s3auth: invalid credential")
	}
	signature := query.Get("X-Amz-Signature")
	if signature == "" {
		return nil, fmt.Errorf("s3auth: missing signature")
	}
	return &Parsed{
		AccessKeyID:   credParts[0],
		Date:          credParts[1],
		Region:        credParts[2],
		Service:       credParts[3],
		SignedHeaders: strings.Split(query.Get("X-Amz-SignedHeaders"), ";"),
		Signature:     signature,
		IsPresigned:   true,
	}, nil
}

type Options struct {
	Region       string // if set, credential scope region must match
	Service      string // default "s3"
	Now          time.Time
	MaxSkew      time.Duration // default 5m
	MaxBodyBytes int64         // default 256MiB
}

func Verify(r *http.Request, accessKey, secretKey string) error {
	return VerifyWithOptions(r, accessKey, secretKey, Options{})
}
func VerifyWithOptions(r *http.Request, accessKey, secretKey string, opts Options) error {
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("s3auth: credentials not configured")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := opts.MaxSkew
	if skew <= 0 {
		skew = 5 * time.Minute
	}
	service := opts.Service
	if service == "" {
		service = "s3"
	}
	var parsed *Parsed
	var err error
	if authHeader := r.Header.Get("Authorization"); authHeader != "" {
		parsed, err = ParseAuthorization(authHeader)
	} else if r.URL.Query().Get("X-Amz-Algorithm") != "" {
		parsed, err = ParsePresignedURL(r.URL.Query())
		if err == nil {
			err = checkPresignedExpiryAt(r.URL.Query(), now)
		}
	} else {
		return fmt.Errorf("s3auth: missing authentication")
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(parsed.AccessKeyID), []byte(accessKey)) != 1 {
		return fmt.Errorf("s3auth: unknown access key")
	}
	if parsed.Service != service {
		return fmt.Errorf("s3auth: credential scope service %q != %q", parsed.Service, service)
	}
	if opts.Region != "" && parsed.Region != opts.Region {
		return fmt.Errorf("s3auth: credential scope region mismatch")
	}
	if parsed.Region == "" {
		return fmt.Errorf("s3auth: missing region in credential scope")
	}
	// signed headers must include host
	hasHost := false
	for _, h := range parsed.SignedHeaders {
		if strings.EqualFold(h, "host") {
			hasHost = true
		}
	}
	if !hasHost {
		return fmt.Errorf("s3auth: host must be a signed header")
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		amzDate = r.URL.Query().Get("X-Amz-Date")
	}
	var reqTime time.Time
	if amzDate != "" {
		reqTime, err = time.Parse("20060102T150405Z", amzDate)
		if err != nil {
			return fmt.Errorf("s3auth: invalid X-Amz-Date")
		}
	} else if d := r.Header.Get("Date"); d != "" {
		reqTime, err = http.ParseTime(d)
		if err != nil {
			return fmt.Errorf("s3auth: invalid Date header")
		}
		amzDate = reqTime.UTC().Format("20060102T150405Z")
	} else {
		return fmt.Errorf("s3auth: missing X-Amz-Date/Date")
	}
	if parsed.Date != reqTime.UTC().Format("20060102") {
		return fmt.Errorf("s3auth: credential scope date does not match request date")
	}
	if !parsed.IsPresigned {
		if reqTime.Before(now.Add(-skew)) || reqTime.After(now.Add(skew)) {
			return fmt.Errorf("s3auth: request timestamp outside allowed skew (replay protection)")
		}
	} else if reqTime.After(now.Add(skew)) {
		return fmt.Errorf("s3auth: presigned URL dated in future")
	}
	// Body hash enforcement
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 256 << 20
	}
	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil {
			return fmt.Errorf("s3auth: reading body: %w", err)
		}
		if int64(len(body)) > maxBody {
			return fmt.Errorf("s3auth: body too large")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	actualHash := hashSHA256(body)
	declared := r.Header.Get("X-Amz-Content-Sha256")
	if declared == "" {
		declared = r.URL.Query().Get("X-Amz-Content-Sha256")
	}
	switch {
	case declared == "" || declared == "UNSIGNED-PAYLOAD":
		if len(body) > 0 {
			return fmt.Errorf("s3auth: unsigned payload with non-empty body refused; send X-Amz-Content-Sha256")
		}
	case strings.HasPrefix(declared, "STREAMING-"):
		return fmt.Errorf("s3auth: streaming signed payload not supported")
	default:
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(declared)), []byte(actualHash)) != 1 {
			return fmt.Errorf("s3auth: payload hash does not match body")
		}
	}
	dateStamp := parsed.Date
	canonicalRequest := buildCanonicalRequest(r, parsed)
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, parsed.Region, parsed.Service)
	stringToSign := fmt.Sprintf("%s\n%s\n%s\n%s", sigV4Algorithm, amzDate, credentialScope, hashSHA256([]byte(canonicalRequest)))
	signingKey := computeSigningKey(secretKey, dateStamp, parsed.Region, parsed.Service)
	expected := hmacSHA256Hex(signingKey, []byte(stringToSign))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(strings.ToLower(parsed.Signature))) != 1 {
		return fmt.Errorf("s3auth: signature does not match")
	}
	return nil
}

func checkPresignedExpiry(query url.Values) error { return checkPresignedExpiryAt(query, time.Now()) }
func checkPresignedExpiryAt(query url.Values, now time.Time) error {
	amzDate := query.Get("X-Amz-Date")
	expires := query.Get("X-Amz-Expires")
	if amzDate == "" || expires == "" {
		return fmt.Errorf("s3auth: presigned URL missing X-Amz-Date/X-Amz-Expires")
	}
	t, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return fmt.Errorf("s3auth: invalid X-Amz-Date")
	}
	expSecs, err := strconv.Atoi(expires)
	if err != nil || expSecs <= 0 || expSecs > 7*24*3600 {
		return fmt.Errorf("s3auth: invalid X-Amz-Expires (1..604800)")
	}
	if now.After(t.Add(time.Duration(expSecs) * time.Second)) {
		return fmt.Errorf("s3auth: presigned URL has expired")
	}
	return nil
}

func buildCanonicalRequest(r *http.Request, parsed *Parsed) string {
	canonicalURI := r.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQueryString := buildCanonicalQueryString(r.URL.Query(), parsed.IsPresigned)

	signedHeaders := append([]string(nil), parsed.SignedHeaders...)
	sort.Strings(signedHeaders)

	var canonicalHeaders strings.Builder
	for _, header := range signedHeaders {
		value := r.Header.Get(header)
		if strings.EqualFold(header, "host") && value == "" {
			value = r.Host
		}
		value = strings.Join(strings.Fields(value), " ")
		canonicalHeaders.WriteString(strings.ToLower(header))
		canonicalHeaders.WriteString(":")
		canonicalHeaders.WriteString(strings.TrimSpace(value))
		canonicalHeaders.WriteString("\n")
	}
	lower := make([]string, len(signedHeaders))
	for i, h := range signedHeaders {
		lower[i] = strings.ToLower(h)
	}
	signedHeadersStr := strings.Join(lower, ";")

	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}

	return fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%s",
		r.Method, canonicalURI, canonicalQueryString, canonicalHeaders.String(), signedHeadersStr, payloadHash)
}

func buildCanonicalQueryString(query url.Values, isPresigned bool) string {
	filtered := make(url.Values)
	for k, v := range query {
		if isPresigned && k == "X-Amz-Signature" {
			continue
		}
		filtered[k] = v
	}
	keys := make([]string, 0, len(filtered))
	for k := range filtered {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), filtered[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func computeSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func hmacSHA256Hex(key, data []byte) string {
	return hex.EncodeToString(hmacSHA256(key, data))
}

func hashSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
