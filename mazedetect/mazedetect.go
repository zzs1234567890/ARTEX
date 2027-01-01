// Package mazedetect implements §40 (反蜜罐二开规划 v12): passive, cross-endpoint
// "same-generator" fingerprinting for maze-type honeypots (e.g. Trapman).
//
// It is two pure functions and nothing else:
//
//   - Extract: turn one verified HTTP probe response into a compact Surface
//     (hash/shape only, never raw content, ≤2KB) stored in assets.extra.
//   - Analyze: given a task's endpoints (each with its latest Surface), build
//     per-family artifact frequency graphs and score each endpoint by
//     independent evidence families + a small per-endpoint modulation.
//
// Design discipline (§40.4):
//   - Single shared shape must never convict (real-world CDNs, shared gateways
//     and multi-brand companies share cookies/headers/skeletons). Only an
//     exact repeated sentence (sen=0.45) can reach the mark line alone; every
//     other family stays below 0.40 and needs a second family or modulation.
//   - Cookie names, CDN headers and generic security headers are dropped at
//     extraction time and re-checked at analysis time.
//   - No network, no DB, no raw target text in the output: deterministic and
//     replayable against saved corpora.
package mazedetect

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Version is the Surface schema version. Surface entries with another
	// version are skipped by Analyze.
	Version = 1

	// MarkScore is the score at/above which a Finding is emitted (medium).
	MarkScore = 0.40
	// HighScore is the score at/above which a Finding is high confidence.
	HighScore = 0.75

	// MinEndpoints is the minimum number of endpoints an artifact must hit
	// within one task before it counts as a shared-shape artifact.
	MinEndpoints = 3
	// MaxFindingsPerTask caps how many endpoints one scan may register.
	MaxFindingsPerTask = 50
	// MaxSurfaceBytes is the JSON budget for assets.extra.honeypot_surface.
	MaxSurfaceBytes = 2048

	maxAnalyzeBytes = 256 * 1024 // Extract analyzes at most the first 256KB
	staleDays       = 180
)

// Surface is the compact fingerprint of one HTTP probe response
// (assets.extra.honeypot_surface, v=1). Every field is a hash, shape or
// bounded scalar — never raw body text or raw token values.
//
// §41 P2 appends five optional fields to v1 (Version stays 1 so historical
// surfaces remain analyzable; absent fields simply skip the new families):
//   - Idm:  "idHash:identityHash" pairs for passive id↔identity mapping
//   - Dup:  duplicate-entity count within one list (cap 16)
//   - Ord:  out-of-order time-pair count in single-time-key lists (cap 16)
//   - N404: "hits/total" for low-popularity paths returning 200 vs normal 404
//   - Hit:  "hits/total" for scan-word paths (denominator ≥8 to emit)
type Surface struct {
	V   int      `json:"v"`
	At  int64    `json:"at"` // probe time (unix seconds); excluded from digests
	ST  int      `json:"st"`
	CT  string   `json:"ct,omitempty"`  // main content type (≤32B)
	Srv string   `json:"srv,omitempty"` // Server header first token (≤32B)
	PB  string   `json:"pb,omitempty"`  // X-Powered-By (≤32B)
	Hdr string   `json:"hdr,omitempty"` // hash of filtered header-name set (16 hex)
	Xh  []string `json:"xh,omitempty"`  // "name:valueShape", filtered custom x-* headers
	Ck  []string `json:"ck,omitempty"`  // cookie names (vendor/session names dropped)
	Tok []string `json:"tok,omitempty"` // "prefix:lenBucket:charset"
	Err string   `json:"err,omitempty"` // hash of JSON error skeleton / HTML error template
	Tot []int64  `json:"tot,omitempty"` // pagination totals (≥20)
	Cad int64    `json:"cad,omitempty"` // equal timestamp interval (seconds)
	Nd  int64    `json:"nd,omitempty"`  // newest plaintext date (unix day)
	Sen []string `json:"sen,omitempty"` // sentence hashes (16B base64)
	JB  bool     `json:"jb,omitempty"`  // application/json declared but invalid
	Hm  string   `json:"hm,omitempty"`  // "pageFamily|serverFamily" mismatch
	Bh  string   `json:"bh,omitempty"`  // normalized body hash (16 hex)
	Idm []string `json:"idm,omitempty"` // §41 P2: "idHash:identityHash" pairs (≤16)
	Dup int      `json:"dup,omitempty"` // §41 P2: duplicate entities within a list (≤16)
	Ord int      `json:"ord,omitempty"` // §41 P2: time inversion pairs (≤16)
	N404 string  `json:"n404,omitempty"` // §41 P2: "hits/total" passive soft-404
	Hit  string  `json:"hit,omitempty"`  // §41 P2: "hits/total" scan-word hit bucket
}

// Endpoint is one task HTTP service endpoint fed to Analyze.
type Endpoint struct {
	AssetID int64
	URL     string
	Host    string
	Port    int
	Scheme  string
	Title   string // assets.page_title, used only for titleBucket
	Surface *Surface
}

// Finding is one endpoint scored at/above MarkScore.
type Finding struct {
	AssetID    int64    `json:"asset_id"`
	Port       int      `json:"port"`
	Scheme     string   `json:"scheme"`
	Score      float64  `json:"score"`
	Confidence string   `json:"confidence"`
	Families   []string `json:"families"`
	Peers      int      `json:"peers"`
	Digest     string   `json:"digest"`
}

// ---------------------------------------------------------------------------
// weights & family order
// ---------------------------------------------------------------------------

// familyOrder is fixed (descending weight) so Families output is deterministic.
// §41 P2 appends five passive-evidence families after the §40 eight; existing
// v1 surfaces emit no artifacts for them, so §40 digests stay byte-identical.
var familyOrder = []string{
	"sen", "tok", "n404", "err", "idm", "xh", "dup", "ord",
	"tot", "cad", "hit", "ck", "hdr",
}

// familyWeight is calibrated against the real 86-host corpus (§40.3 v3.1):
// only sen may reach MarkScore alone; ck/hdr are empirically shared by
// unrelated hosts (CDNs / multi-brand companies) and stay "seasoning only".
// §41.3.3 adds five passive families with conservative weights; at least
// two independent new families must hold before any of them may contribute.
var familyWeight = map[string]float64{
	"sen":  0.45,
	"tok":  0.35,
	"n404": 0.30,
	"err":  0.30,
	"idm":  0.25,
	"xh":   0.25,
	"dup":  0.20,
	"ord":  0.20,
	"tot":  0.20,
	"cad":  0.20,
	"hit":  0.20,
	"ck":   0.15,
	"hdr":  0.10,
}

// newFamilies are §41 P2's passive evidence families, gated by minNewFamilies.
var newFamilies = map[string]bool{
	"n404": true, "idm": true, "dup": true, "ord": true, "hit": true,
}

const (
	minNewFamilies = 2
	modHm          = 0.15
	modBroken      = 0.10
	modStale       = 0.05
	modCap         = 0.25
	titleBucket    = 2
	maxIdmPairs    = 16
	maxAnomalyCount = 16
)

// ---------------------------------------------------------------------------
// Extract
// ---------------------------------------------------------------------------

var (
	reScriptStyle = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	reHTMLTag     = regexp.MustCompile(`(?s)<[^>]*>`)
	reTitle       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reSentenceSep = regexp.MustCompile(`[.!?。！？\n]+`)
	rePrefixedTok = regexp.MustCompile(`\b([A-Za-z]{2,8})[_\-]([A-Za-z0-9_\-]{16,})\b`)
	reBearerTok   = regexp.MustCompile(`(?i)bearer\s+([A-Za-z0-9._\-]{20,})`)
	reDateISO     = regexp.MustCompile(`\b((?:19|20|21)\d{2})[-/.](\d{1,2})[-/.](\d{1,2})\b`)
	reDateCN      = regexp.MustCompile(`((?:19|20|21)\d{2})年(\d{1,2})月(\d{1,2})日`)
)

// headerNoise names never contribute to the header-set hash: volatile or
// transport headers shared by every HTTP server on earth.
var headerNoise = map[string]bool{
	"date": true, "content-length": true, "connection": true, "keep-alive": true,
	"transfer-encoding": true, "set-cookie": true, "expires": true, "cache-control": true,
	"etag": true, "last-modified": true, "vary": true, "content-encoding": true,
	"pragma": true, "age": true, "cf-ray": true, "cf-cache-status": true, "x-request-id": true,
}

// vendorCookieExact / vendorCookiePrefix: analytics, consent, CDN/WAF and
// generic session cookie names dropped before fingerprinting (real-corpus
// calibration: _abck/bm_sz appear on 10-12 unrelated hosts, PHPSESSID etc.
// appear on virtually every PHP site).
var vendorCookieExact = map[string]bool{
	"_ga": true, "_gid": true, "_gat": true, "_gcl_au": true, "_abck": true,
	"bm_sz": true, "ak_bmsc": true, "_scid": true, "_fbp": true, "phpsessid": true,
	"jsessionid": true, "session": true, "sessionid": true, "connect.sid": true,
	"csrftoken": true, "xsrf-token": true, "laravel_session": true,
	"asp.net_sessionid": true, "aspsessionid": true, "ci_session": true,
	"_mkto_trk": true, "intercom-id": true, "fs_uid": true, "_ttp": true,
	"utag_main": true, "amplitude_id": true, "ajs_anonymous_id": true,
	"_hjabsolute": true, "_hjid": true, "wordpress_test_cookie": true,
}

var vendorCookiePrefixes = []string{
	"_gcl", "__utm", "utag", "swimlane_", "akaalb_", "akaas_", "bm_s", "bm_so",
	"ak_bm", "_hj", "amplitude", "amp_", "mp_", "_pin_unauth", "intercom-",
	"ajs_", "_rdt_uuid", "ttclid", "_uetvid", "_uetsid", "hubspot", "__hs",
	"wordpress_", "wp-settings", "_shopify", "cart", "secure_customer",
	"optimizely", "fs_lua", "fs_uid", "krb_cookie",
}

// excludedXHeader / excludedXPrefix: CDN, WAF, generic security and framework
// headers that say nothing about the generator behind a service.
var excludedXHeader = map[string]bool{
	"x-frame-options": true, "x-content-type-options": true, "x-xss-protection": true,
	"x-download-options": true, "x-permitted-cross-domain-policies": true,
	"x-ua-compatible": true, "x-dns-prefetch-control": true, "x-runtime": true,
	"x-powered-by": true, "x-robots-tag": true, "x-request-id": true, "x-served-by": true,
	"x-cache": true, "x-cache-hits": true, "x-timer": true, "x-cacheable": true,
	"x-proxy-cache": true, "x-cdn": true, "x-proxy": true, "x-varnish": true,
	"x-sucuri-id": true, "x-generator": true, "x-real-ip": true, "x-forwarded-for": true,
	"x-forwarded-proto": true, "x-forwarded-host": true, "x-response-time": true,
	"x-aspnet-version": true, "x-aspnetmvc-version": true, "x-sourcemap": true,
}

var excludedXPrefixes = []string{
	"x-amz-", "x-amzn-", "x-akamai-", "x-cache", "x-fastly", "x-envoy", "x-b3-",
	"x-wf-", "x-ms-", "x-azure-", "x-vercel", "x-nextjs", "x-varnish", "x-sucuri",
	"x-cdn", "x-proxy", "x-served", "x-trace", "x-request-", "x-correlation-",
	"x-runtime", "x-drupal", "x-shopify", "x-github-", "x-ratelimit", "x-oauth",
	"x-twitter", "x-stripe", "x-kubernetes", "x-kong", "x-newrelic", "x-datadog",
}

// publicTokenPrefixes are well-known token prefixes (GitHub, GitLab, AWS,
// Slack, Google, Stripe, OpenAI...): shared across independent services by
// design → never evidence.
var publicTokenPrefixes = map[string]bool{
	"ghp": true, "gho": true, "ghu": true, "ghs": true, "ghr": true, "github": true,
	"glpat": true, "sk": true, "pk": true, "rk": true, "akia": true, "asia": true,
	"xoxb": true, "xoxp": true, "xapp": true, "aiza": true, "ya29": true, "eyj": true,
	"whsec": true, "sbp": true, "sb_": true, "npm": true, "hf": true, "dop": true,
	"shpat": true, "shpss": true, "pat": true, "token": true,
}

var boilerplatePhrases = []string{
	"copyright", "©", "all rights reserved", "privacy", "terms", "cookie",
	"icp备", "京icp", "备案号", "版权所有", "隐私政策", "服务条款", "powered by",
}

// Extract turns one verified HTTP response into a Surface, or nil when the
// response is non-textual (binary/font/image/…). Pure: callers pass `now`.
func Extract(status int, headers http.Header, body []byte, now time.Time) *Surface {
	if headers == nil {
		headers = http.Header{}
	}
	if len(body) > maxAnalyzeBytes {
		body = body[:maxAnalyzeBytes]
	}
	ct := mainContentType(headers.Get("Content-Type"))
	if !isTextual(ct, body) {
		return nil
	}
	s := &Surface{
		V:  Version,
		At: now.Unix(),
		ST: status,
		CT: truncate(ct, 32),
	}
	s.Srv = normalizeServer(headers.Get("Server"))
	s.PB = truncate(strings.ToLower(strings.TrimSpace(headers.Get("X-Powered-By"))), 32)
	s.Hdr = headerSetHash(headers)
	s.Xh = extractXHeaders(headers)
	s.Ck = extractCookieNames(headers.Values("Set-Cookie"))

	raw := string(body)
	s.Bh = hashHex16(normalizeBody(raw))

	isJSON := isJSONCT(ct)
	var parsed any
	jsonOK := false
	if isJSON && len(bytes.TrimSpace(body)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			jsonOK = true
		} else {
			s.JB = true
		}
	}
	txt := plainText(ct, raw, parsed, jsonOK)
	s.Nd = newestDay(txt)

	if jsonOK {
		if status >= 400 || jsonHasErrorKey(parsed) {
			s.Err = jsonSkeletonHash(parsed)
		}
		s.Tot = jsonTotals(parsed)
		s.Cad = findCadence(parsed, 0)
		// §41 P2: passive entity consistency (id↔identity, duplicates, order).
		s.Idm, s.Dup, s.Ord = extractEntityAnomalies(parsed, true)
	} else if status >= 400 && isHTMLCT(ct) {
		s.Err = htmlErrorHash(raw, status)
	}
	if status >= 400 && isHTMLCT(ct) {
		s.Hm = headerPageMismatch(s.Srv, raw)
	}
	s.Tok = extractTokens(raw)
	s.Sen = extractSentenceHashes(ct, raw, parsed, jsonOK)
	s.trimBudget()
	return s
}

func mainContentType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func isJSONCT(ct string) bool {
	return ct == "application/json" || ct == "text/json" || strings.HasSuffix(ct, "+json")
}

func isHTMLCT(ct string) bool {
	return ct == "text/html" || ct == "application/xhtml+xml"
}

func looksHTML(body []byte) bool {
	head := body
	if len(head) > 1024 {
		head = head[:1024]
	}
	l := strings.ToLower(string(head))
	return strings.Contains(l, "<html") || strings.Contains(l, "<!doctype html") || strings.Contains(l, "<title")
}

func looksBinary(body []byte) bool {
	n := len(body)
	if n > 1024 {
		n = 1024
	}
	return bytes.IndexByte(body[:n], 0) >= 0
}

func isTextual(ct string, body []byte) bool {
	if len(body) > 0 && looksBinary(body) {
		return false
	}
	if ct == "" {
		return true
	}
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	if isJSONCT(ct) || ct == "application/xml" || strings.HasSuffix(ct, "+xml") ||
		ct == "application/xhtml+xml" || ct == "application/javascript" ||
		ct == "application/x-javascript" || ct == "application/x-www-form-urlencoded" ||
		ct == "application/yaml" || ct == "application/x-yaml" || ct == "application/ld+json" {
		return true
	}
	return false
}

func truncate(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Trim to a valid rune boundary so JSON stays well-formed.
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func normalizeBody(raw string) string {
	return strings.Join(strings.Fields(raw), " ")
}

func normalizeServer(v string) string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(v)))
	if len(fields) == 0 {
		return ""
	}
	return truncate(fields[0], 32)
}

// ServerFamily maps a Server header token to a coarse family used only for
// "cross-stack diversity" requirements (never as evidence itself).
func ServerFamily(srv string) string {
	tok := strings.ToLower(strings.TrimSpace(srv))
	if tok == "" {
		return ""
	}
	if i := strings.IndexAny(tok, " \t"); i >= 0 {
		tok = tok[:i]
	}
	full := tok
	if i := strings.IndexByte(tok, '/'); i >= 0 {
		tok = tok[:i]
	}
	switch {
	case strings.Contains(full, "nginx") || strings.Contains(full, "openresty") || strings.Contains(full, "tengine"):
		return "nginx"
	case strings.Contains(full, "coyote") || strings.Contains(full, "tomcat"):
		return "tomcat"
	case strings.Contains(full, "apache"):
		return "apache"
	case strings.Contains(full, "microsoft-iis") || tok == "iis":
		return "iis"
	case strings.Contains(full, "cloudflare"):
		return "cloudflare"
	case strings.Contains(full, "akamai"):
		return "akamai"
	case strings.Contains(full, "cloudfront"):
		return "cloudfront"
	case strings.Contains(full, "envoy"):
		return "envoy"
	case strings.Contains(full, "caddy"):
		return "caddy"
	case strings.Contains(full, "litespeed"):
		return "litespeed"
	case strings.Contains(full, "gunicorn"):
		return "gunicorn"
	case strings.Contains(full, "uvicorn"):
		return "uvicorn"
	case strings.Contains(full, "jetty"):
		return "jetty"
	case strings.Contains(full, "kestrel"):
		return "kestrel"
	case strings.Contains(full, "werkzeug"):
		return "werkzeug"
	case strings.Contains(full, "lighttpd"):
		return "lighttpd"
	case strings.Contains(full, "haproxy"):
		return "haproxy"
	case strings.Contains(full, "traefik"):
		return "traefik"
	}
	return truncate(tok, 16)
}

// TitleBucket normalizes a page title into a coarse "different site" bucket:
// digits and punctuation dropped, lowercased, first two words (or "?").
func TitleBucket(title string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		switch {
		case unicode.IsDigit(r):
			continue
		case unicode.IsLetter(r):
			b.WriteRune(r)
		default:
			b.WriteByte(' ')
		}
	}
	fields := strings.Fields(b.String())
	if len(fields) == 0 {
		return "?"
	}
	if len(fields) > titleBucket {
		fields = fields[:titleBucket]
	}
	return strings.Join(fields, " ")
}

func hashHex16(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// ---------------------------------------------------------------------------
// Extract: header / cookie / token / date extraction
// ---------------------------------------------------------------------------

func headerSetHash(h http.Header) string {
	set := make(map[string]struct{}, len(h))
	for name := range h {
		n := strings.ToLower(strings.TrimSpace(name))
		if n == "" || headerNoise[n] {
			continue
		}
		set[n] = struct{}{}
	}
	// Fewer than 4 filtered header names is too generic to be a shape:
	// real-corpus calibration showed 6 unrelated hosts sharing exactly
	// "content-type,server". Extraction drops those instead of relying on the
	// analyzer to know the original count from a hash.
	if len(set) < 4 {
		return ""
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return hashHex16(strings.Join(names, "\n"))
}

func isExcludedXHeader(name string) bool {
	if excludedXHeader[name] {
		return true
	}
	for _, p := range excludedXPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func extractXHeaders(h http.Header) []string {
	seen := make(map[string]struct{})
	for name, vals := range h {
		n := strings.ToLower(strings.TrimSpace(name))
		if !strings.HasPrefix(n, "x-") || isExcludedXHeader(n) {
			continue
		}
		val := ""
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				val = v
				break
			}
		}
		shape := shapeValue(val)
		if shape == "" {
			continue
		}
		seen[n+":"+shape] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for e := range seen {
		out = append(out, e)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// shapeValue turns a header value into a stable shape: hex runs >=8 → H,
// digit runs → N, letter runs → A, everything else kept verbatim, ≤40 chars.
func shapeValue(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return ""
	}
	if len(v) > 80 {
		v = v[:80]
	}
	var b strings.Builder
	for i := 0; i < len(v); {
		c := v[i]
		if isAlnumByte(c) {
			j := i
			for j < len(v) && isAlnumByte(v[j]) {
				j++
			}
			tok := v[i:j]
			switch {
			case len(tok) >= 8 && allHex(tok) && containsDigit(tok):
				b.WriteByte('H')
			case allDigits(tok):
				b.WriteByte('N')
			case allLetters(tok):
				b.WriteByte('A')
			default:
				for k := 0; k < len(tok); {
					if tok[k] >= '0' && tok[k] <= '9' {
						for k < len(tok) && tok[k] >= '0' && tok[k] <= '9' {
							k++
						}
						b.WriteByte('N')
					} else {
						for k < len(tok) && tok[k] >= 'a' && tok[k] <= 'z' {
							k++
						}
						b.WriteByte('A')
					}
				}
			}
			i = j
			continue
		}
		if c == ' ' || c == '\t' {
			if b.Len() > 0 && b.String()[b.Len()-1] != ' ' {
				b.WriteByte(' ')
			}
		} else {
			b.WriteByte(c)
		}
		i++
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func isAlnumByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func allHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func allLetters(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
			return false
		}
	}
	return true
}

func containsDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func isVendorOrSessionCookie(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	if vendorCookieExact[n] {
		return true
	}
	for _, p := range vendorCookiePrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func extractCookieNames(values []string) []string {
	seen := make(map[string]struct{})
	for _, sc := range values {
		// Only the first "name=value" pair is the cookie; the rest are
		// attributes (Path, Domain, Expires, SameSite, HttpOnly…).
		first := strings.SplitN(sc, ";", 2)[0]
		kv := strings.SplitN(strings.TrimSpace(first), "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(kv[0]))
		if name == "" || len(name) > 64 || isVendorOrSessionCookie(name) {
			continue
		}
		valid := true
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
				valid = false
				break
			}
		}
		if valid {
			seen[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func isPublicTokenPrefix(prefix string) bool {
	prefix = strings.ToLower(prefix)
	if publicTokenPrefixes[prefix] {
		return true
	}
	for p := range publicTokenPrefixes {
		if strings.HasPrefix(prefix, p) {
			return true
		}
	}
	return false
}

func tokenCharset(tok string) string {
	if allHex(tok) {
		return "hex"
	}
	hasSep := false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c == '_' || c == '-' || c == '+' || c == '/' || c == '=' || c == '.' {
			hasSep = true
		}
	}
	if hasSep {
		return "b64"
	}
	return "alnum"
}

func tokenLenBucket(n int) string {
	switch {
	case n < 24:
		return "16"
	case n < 40:
		return "24"
	default:
		return "40"
	}
}

func tokenShape(prefix, tok string) string {
	return strings.ToLower(prefix) + ":" + tokenLenBucket(len(tok)) + ":" + tokenCharset(tok)
}

func extractTokens(raw string) []string {
	seen := make(map[string]struct{})
	add := func(prefix, tok string) {
		prefix = strings.ToLower(prefix)
		if prefix == "" || len(tok) < 16 || isPublicTokenPrefix(prefix) {
			return
		}
		if strings.HasPrefix(prefix, "eyj") || strings.HasPrefix(tok, "eyJ") {
			return
		}
		seen[tokenShape(prefix, tok)] = struct{}{}
	}
	for _, m := range rePrefixedTok.FindAllStringSubmatch(raw, 64) {
		add(m[1], m[2])
	}
	for _, m := range reBearerTok.FindAllStringSubmatch(raw, 32) {
		tok := m[1]
		if strings.HasPrefix(tok, "eyJ") {
			continue // JWT bearer tokens
		}
		// Trim trailing dots/dashes that are usually sentence punctuation.
		tok = strings.TrimRight(tok, ".-")
		if len(tok) < 20 {
			continue
		}
		seen[tokenShape("bearer", tok)] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// ---------------------------------------------------------------------------
// Extract: JSON / HTML helpers
// ---------------------------------------------------------------------------

func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case json.Number, float64, int, int64:
		return "number"
	case bool:
		return "bool"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return "other"
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// jsonSkeletonHash hashes an ordered "path:type" list of a JSON document.
// Two gateways emitting the same envelope shape collide on purpose (weight
// 0.30 < MarkScore, so it takes another independent family to convict).
func jsonSkeletonHash(v any) string {
	var b strings.Builder
	var walk func(x any, path string, depth int)
	walk = func(x any, path string, depth int) {
		if depth > 8 || b.Len() > 8192 {
			return
		}
		switch t := x.(type) {
		case map[string]any:
			for _, k := range sortedKeys(t) {
				p := path + "." + k
				b.WriteString(p)
				b.WriteByte(':')
				b.WriteString(jsonTypeName(t[k]))
				b.WriteByte('\n')
				walk(t[k], p, depth+1)
			}
		case []any:
			for _, e := range t {
				walk(e, path+"[]", depth+1)
			}
		}
	}
	walk(v, "$", 0)
	return hashHex16(b.String())
}

func jsonHasErrorKey(v any) bool {
	found := false
	var walk func(x any, depth int)
	walk = func(x any, depth int) {
		if found || depth > 6 {
			return
		}
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "error") || lk == "message" || lk == "code" || lk == "status" ||
					strings.HasSuffix(lk, "_message") || strings.HasSuffix(lk, "_code") || strings.HasSuffix(lk, "_status") {
					found = true
					return
				}
				walk(val, depth+1)
				if found {
					return
				}
			}
		case []any:
			if len(t) > 0 {
				walk(t[0], depth+1)
			}
		}
	}
	walk(v, 0)
	return found
}

func jsonNumberInt(v any) (int64, bool) {
	switch t := v.(type) {
	case json.Number:
		s := t.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	case float64:
		if t != math.Trunc(t) {
			return 0, false
		}
		return int64(t), true
	case int64:
		return t, true
	case int:
		return int64(t), true
	}
	return 0, false
}

func jsonTotals(v any) []int64 {
	seen := make(map[int64]struct{})
	var walk func(x any, depth int)
	walk = func(x any, depth int) {
		if depth > 8 {
			return
		}
		switch t := x.(type) {
		case map[string]any:
			for _, k := range sortedKeys(t) {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "total") || strings.Contains(lk, "records") || strings.Contains(lk, "count") {
					if n, ok := jsonNumberInt(t[k]); ok && n >= 20 {
						seen[n] = struct{}{}
					}
				}
				walk(t[k], depth+1)
			}
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		}
	}
	walk(v, 0)
	if len(seen) == 0 {
		return nil
	}
	out := make([]int64, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

var timeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04",
	"2006/01/02 15:04:05",
	"2006-01-02",
}

func parseTimeValue(v any) (int64, bool) {
	const minTS, maxTS = 946684800, 4102444800 // 2000-01-01 .. 2100-01-01
	switch t := v.(type) {
	case json.Number, float64, int64, int:
		n, ok := jsonNumberInt(t)
		if !ok {
			return 0, false
		}
		if n > 1_000_000_000_000 { // milliseconds
			n /= 1000
		}
		if n < minTS || n > maxTS {
			return 0, false
		}
		return n, true
	case string:
		s := strings.TrimSpace(t)
		if s == "" || len(s) > 40 {
			return 0, false
		}
		for _, layout := range timeLayouts {
			if ts, err := time.Parse(layout, s); err == nil {
				u := ts.Unix()
				if u >= minTS && u <= maxTS {
					return u, true
				}
			}
		}
	}
	return 0, false
}

const (
	minCadence = 60
	maxCadence = 30 * 24 * 3600
)

func collectTimeValues(v any, out *[]int64, depth int) {
	if depth > 3 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			collectTimeValues(t[k], out, depth+1)
		}
	case []any:
		for _, e := range t {
			collectTimeValues(e, out, depth+1)
		}
	default:
		if ts, ok := parseTimeValue(t); ok {
			*out = append(*out, ts)
		}
	}
}

func arrayCadence(arr []any) int64 {
	var ts []int64
	for _, e := range arr {
		collectTimeValues(e, &ts, 0)
	}
	if len(ts) < 4 {
		return 0
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	uniq := ts[:0]
	for _, v := range ts {
		if len(uniq) == 0 || uniq[len(uniq)-1] != v {
			uniq = append(uniq, v)
		}
	}
	if len(uniq) < 4 {
		return 0
	}
	run := 1
	var prev int64
	for i := 1; i < len(uniq); i++ {
		d := uniq[i] - uniq[i-1]
		if i > 1 && d == prev {
			run++
		} else {
			run = 1
		}
		prev = d
		if run >= 3 && d >= minCadence && d <= maxCadence {
			return d
		}
	}
	return 0
}

func findCadence(v any, depth int) int64 {
	if depth > 8 {
		return 0
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			if d := findCadence(t[k], depth+1); d > 0 {
				return d
			}
		}
	case []any:
		if d := arrayCadence(t); d > 0 {
			return d
		}
		for _, e := range t {
			if d := findCadence(e, depth+1); d > 0 {
				return d
			}
		}
	}
	return 0
}

func stripHTML(raw string) string {
	s := reScriptStyle.ReplaceAllString(raw, " ")
	// <title> is document metadata, not body prose: leaving it in would prefix
	// the first body sentence with a page-specific title and defeat exact
	// sentence matching across endpoints.
	s = htmlTitleRe.ReplaceAllString(s, " ")
	s = reHTMLTag.ReplaceAllString(s, " ")
	return html.UnescapeString(s)
}

func plainText(ct, raw string, parsed any, jsonOK bool) string {
	if jsonOK {
		var b strings.Builder
		var walk func(x any, depth int)
		walk = func(x any, depth int) {
			if depth > 8 || b.Len() > 64*1024 {
				return
			}
			switch t := x.(type) {
			case map[string]any:
				for _, k := range sortedKeys(t) {
					walk(t[k], depth+1)
				}
			case []any:
				for _, e := range t {
					walk(e, depth+1)
				}
			case string:
				b.WriteString(t)
				b.WriteByte('\n')
			}
		}
		walk(parsed, 0)
		return b.String()
	}
	if isHTMLCT(ct) || looksHTML([]byte(raw)) {
		return stripHTML(raw)
	}
	return raw
}

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func newestDay(text string) int64 {
	best := int64(0)
	consider := func(y, m, d int) {
		if y < 2000 || y > 2100 || m < 1 || m > 12 || d < 1 || d > 31 {
			return
		}
		t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
		if t.Year() != y || int(t.Month()) != m || t.Day() != d {
			return
		}
		day := t.Unix() / 86400
		if day > best {
			best = day
		}
	}
	for _, m := range reDateISO.FindAllStringSubmatch(text, 256) {
		y, _ := strconv.Atoi(m[1])
		mo, _ := strconv.Atoi(m[2])
		d, _ := strconv.Atoi(m[3])
		consider(y, mo, d)
	}
	for _, m := range reDateCN.FindAllStringSubmatch(text, 256) {
		y, _ := strconv.Atoi(m[1])
		mo, _ := strconv.Atoi(m[2])
		d, _ := strconv.Atoi(m[3])
		consider(y, mo, d)
	}
	return best
}

func htmlErrorHash(raw string, status int) string {
	title := ""
	if m := htmlTitleRe.FindStringSubmatch(raw); m != nil {
		title = strings.ToLower(strings.Join(strings.Fields(html.UnescapeString(m[1])), " "))
	}
	text := []rune(strings.Join(strings.Fields(stripHTML(raw)), " "))
	if len(text) > 80 {
		text = text[:80]
	}
	return hashHex16(title + "|" + strings.ToLower(string(text)) + "|" + strconv.Itoa(status))
}

// headerPageMismatch detects default error pages (nginx/apache/iis/tomcat/
// caddy) whose claimed server family disagrees with the Server header (or the
// Server header is missing on a default nginx page). Returns "page|server"
// (server="none" when absent), or "" when no mismatch.
func headerPageMismatch(srv, raw string) string {
	lower := strings.ToLower(raw)
	page := ""
	switch {
	case strings.Contains(lower, "<center>nginx") || strings.Contains(lower, "nginx</center>") ||
		(strings.Contains(lower, "nginx") && strings.Contains(lower, "404 not found")):
		page = "nginx"
	case strings.Contains(lower, "server at") && strings.Contains(lower, "port") && strings.Contains(lower, "apache"):
		page = "apache"
	case strings.Contains(lower, "iis windows server") ||
		(strings.Contains(lower, "server error in") && strings.Contains(lower, "application")):
		page = "iis"
	case strings.Contains(lower, "apache tomcat") || strings.Contains(lower, "tomcat") && strings.Contains(lower, "error report"):
		page = "tomcat"
	case strings.Contains(lower, "caddy") && (strings.Contains(lower, "404") || strings.Contains(lower, "error")):
		page = "caddy"
	}
	if page == "" {
		return ""
	}
	fam := ServerFamily(srv)
	if fam == page {
		return ""
	}
	if fam == "" {
		fam = "none"
	}
	return page + "|" + fam
}

// ---------------------------------------------------------------------------
// Extract: sentences
// ---------------------------------------------------------------------------

func isBoilerplate(lower string) bool {
	for _, p := range boilerplatePhrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func extractSentenceHashes(ct, raw string, parsed any, jsonOK bool) []string {
	if isJSONCT(ct) && !jsonOK {
		return nil // broken JSON: raw bytes are not prose
	}
	text := plainText(ct, raw, parsed, jsonOK)
	segs := reSentenceSep.Split(text, -1)
	type cand struct {
		n    int
		hash string
	}
	seen := make(map[string]struct{})
	var cands []cand
	for _, seg := range segs {
		norm := strings.Join(strings.Fields(seg), " ")
		if norm == "" {
			continue
		}
		lower := strings.ToLower(norm)
		n := utf8.RuneCountInString(lower)
		if n < 40 || n > 300 {
			continue
		}
		if isBoilerplate(lower) {
			continue
		}
		sum := sha256.Sum256([]byte(lower))
		h := base64.RawStdEncoding.EncodeToString(sum[:16])
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		cands = append(cands, cand{n: n, hash: h})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].n != cands[j].n {
			return cands[i].n > cands[j].n
		}
		return cands[i].hash < cands[j].hash
	})
	if len(cands) > 32 {
		cands = cands[:32]
	}
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.hash)
	}
	sort.Strings(out)
	return out
}

// trimBudget enforces MaxSurfaceBytes by dropping the least essential fields
// first (longest sentence list first, then other bounded arrays).
func (s *Surface) trimBudget() {
	if len(s.Sen) > 32 {
		s.Sen = s.Sen[:32]
	}
	if len(s.Tok) > 8 {
		s.Tok = s.Tok[:8]
	}
	if len(s.Xh) > 8 {
		s.Xh = s.Xh[:8]
	}
	if len(s.Ck) > 8 {
		s.Ck = s.Ck[:8]
	}
	if len(s.Tot) > 4 {
		s.Tot = s.Tot[:4]
	}
	for i := 0; i < 32; i++ {
		b, err := json.Marshal(s)
		if err == nil && len(b) <= MaxSurfaceBytes {
			return
		}
		switch {
		case len(s.Sen) > 0:
			s.Sen = s.Sen[:len(s.Sen)/2]
			if len(s.Sen) == 0 {
				s.Sen = nil
			}
		case len(s.Tok) > 0:
			s.Tok = s.Tok[:len(s.Tok)/2]
			if len(s.Tok) == 0 {
				s.Tok = nil
			}
		case len(s.Xh) > 0:
			s.Xh = s.Xh[:len(s.Xh)/2]
			if len(s.Xh) == 0 {
				s.Xh = nil
			}
		case len(s.Ck) > 0:
			s.Ck = s.Ck[:len(s.Ck)/2]
			if len(s.Ck) == 0 {
				s.Ck = nil
			}
		case len(s.Tot) > 0:
			s.Tot = s.Tot[:len(s.Tot)/2]
			if len(s.Tot) == 0 {
				s.Tot = nil
			}
		case len(s.Idm) > 0:
			s.Idm = s.Idm[:len(s.Idm)/2]
			if len(s.Idm) == 0 {
				s.Idm = nil
			}
		case s.Ord > 0:
			s.Ord = 0
		case s.Dup > 0:
			s.Dup = 0
		case s.N404 != "":
			s.N404 = ""
		case s.Hit != "":
			s.Hit = ""
		default:
			s.Bh = ""
			s.Nd = 0
			s.Cad = 0
			s.Err = ""
			s.Hdr = ""
			s.PB = ""
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Analyze
// ---------------------------------------------------------------------------

func surfaceArtifacts(family string, s *Surface) []string {
	switch family {
	case "sen":
		return s.Sen
	case "tok":
		return s.Tok
	case "err":
		if s.Err != "" {
			return []string{s.Err}
		}
	case "xh":
		return s.Xh
	case "ck":
		return s.Ck
	case "tot":
		if len(s.Tot) > 0 {
			out := make([]string, 0, len(s.Tot))
			for _, v := range s.Tot {
				out = append(out, strconv.FormatInt(v, 10))
			}
			return out
		}
	case "cad":
		if s.Cad > 0 {
			return []string{strconv.FormatInt(s.Cad, 10)}
		}
	case "hdr":
		if s.Hdr != "" {
			return []string{s.Hdr}
		}
	case "dup":
		if s.Dup > 0 {
			return []string{strconv.Itoa(s.Dup)}
		}
	case "ord":
		if s.Ord > 0 {
			return []string{strconv.Itoa(s.Ord)}
		}
	case "n404":
		if passiveBucketPositive(s.N404, 3, 2, 0.5) {
			return []string{"pos"}
		}
	case "hit":
		if passiveBucketPositive(s.Hit, 8, 4, 0.5) {
			return []string{"pos"}
		}
	// idm pairs are aggregated cross-endpoint in Analyze before scoring.
	}
	return nil
}

func artifactQualified(family, artifact string, nodes map[int]bool, eps []Endpoint) bool {
	if len(nodes) < MinEndpoints {
		return false
	}
	buckets := make(map[string]struct{})
	for i := range nodes {
		buckets[TitleBucket(eps[i].Title)] = struct{}{}
	}
	if len(buckets) < 2 {
		return false
	}
	switch family {
	case "tot":
		v, err := strconv.ParseInt(artifact, 10, 64)
		return err == nil && v >= 20 && v%100 != 0
	case "cad":
		v, err := strconv.ParseInt(artifact, 10, 64)
		return err == nil && v >= minCadence && v <= maxCadence
	case "hdr":
		fams := make(map[string]struct{})
		for i := range nodes {
			fams[ServerFamily(eps[i].Surface.Srv)] = struct{}{}
		}
		return len(fams) >= 2
	case "tok":
		prefix := artifact
		if i := strings.IndexByte(prefix, ':'); i >= 0 {
			prefix = prefix[:i]
		}
		return !isPublicTokenPrefix(prefix)
	case "ck":
		return !isVendorOrSessionCookie(artifact)
	case "xh":
		// Extraction already dropped generic/CDN headers; value shape "-"
		// (empty) never leaves Extract.
		return !strings.HasSuffix(artifact, ":-")
	case "dup", "ord":
		n, err := strconv.Atoi(artifact)
		return err == nil && n >= 1 && n <= maxAnomalyCount
	case "n404", "hit":
		return artifact == "pos"
	}
	return true
}

// idmConflictEndpoints finds endpoints whose hashed id↔identity pairs conflict
// across the task (same id mapped to ≥2 identities, or same identity to ≥2 ids).
// It applies the same ≥3 endpoints / ≥2 title buckets qualification as §40.
func idmConflictEndpoints(eps []Endpoint) map[int]bool {
	byID := make(map[string]map[string]bool)
	byIdent := make(map[string]map[string]bool)
	pairOwner := make(map[string]map[int]bool)
	for i, ep := range eps {
		if ep.Surface == nil {
			continue
		}
		for _, p := range ep.Surface.Idm {
			parts := strings.SplitN(p, ":", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				continue
			}
			if byID[parts[0]] == nil {
				byID[parts[0]] = make(map[string]bool)
			}
			byID[parts[0]][parts[1]] = true
			if byIdent[parts[1]] == nil {
				byIdent[parts[1]] = make(map[string]bool)
			}
			byIdent[parts[1]][parts[0]] = true
			if pairOwner[p] == nil {
				pairOwner[p] = make(map[int]bool)
			}
			pairOwner[p][i] = true
		}
	}
	out := make(map[int]bool)
	for p, owners := range pairOwner {
		parts := strings.SplitN(p, ":", 2)
		if len(byID[parts[0]]) > 1 || len(byIdent[parts[1]]) > 1 {
			for i := range owners {
				out[i] = true
			}
		}
	}
	if len(out) < MinEndpoints {
		return nil
	}
	buckets := make(map[string]struct{})
	for i := range out {
		buckets[TitleBucket(eps[i].Title)] = struct{}{}
	}
	if len(buckets) < 2 {
		return nil
	}
	return out
}

// Analyze scores a task's endpoints. The input slice is not mutated. Findings
// are sorted by score desc, then endpoint identity, capped at
// MaxFindingsPerTask. now is used only for the staleness modulation.
func Analyze(endpoints []Endpoint, now time.Time) []Finding {
	// Filter + dedupe by endpoint identity, keeping the latest probe.
	byKey := make(map[string]Endpoint)
	for _, ep := range endpoints {
		if ep.Surface == nil || ep.Surface.V != Version || ep.Surface.ST == 0 {
			continue
		}
		if ep.AssetID <= 0 || ep.Port < 1 || ep.Port > 65535 {
			continue
		}
		key := strconv.FormatInt(ep.AssetID, 10) + "|" + strconv.Itoa(ep.Port) + "|" + strings.ToLower(ep.Scheme)
		if prev, ok := byKey[key]; ok {
			if prev.Surface.At >= ep.Surface.At {
				continue
			}
		}
		byKey[key] = ep
	}
	if len(byKey) < MinEndpoints {
		return nil
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	eps := make([]Endpoint, 0, len(keys))
	for _, k := range keys {
		eps = append(eps, byKey[k])
	}

	// Build per-family artifact → endpoint set.
	hits := make(map[string]map[string]map[int]bool)
	for i, ep := range eps {
		for _, fam := range familyOrder {
			for _, a := range surfaceArtifacts(fam, ep.Surface) {
				if a == "" {
					continue
				}
				if hits[fam] == nil {
					hits[fam] = make(map[string]map[int]bool)
				}
				if hits[fam][a] == nil {
					hits[fam][a] = make(map[int]bool)
				}
				hits[fam][a][i] = true
			}
		}
	}

	// Filter to qualified artifacts.
	qual := make(map[string]map[string]map[int]bool)
	for _, fam := range familyOrder {
		for a, set := range hits[fam] {
			if !artifactQualified(fam, a, set, eps) {
				continue
			}
			if qual[fam] == nil {
				qual[fam] = make(map[string]map[int]bool)
			}
			qual[fam][a] = set
		}
	}
	// §41 P2 idm is a cross-endpoint conflict, not a shared artifact value.
	if conflict := idmConflictEndpoints(eps); len(conflict) > 0 {
		qual["idm"] = map[string]map[int]bool{"conflict": conflict}
	}

	nowDay := now.Unix() / 86400
	var findings []Finding
	for i, ep := range eps {
		famArts := make(map[string][]string)
		peers := make(map[int]bool)
		for _, fam := range familyOrder {
			for a, set := range qual[fam] {
				if !set[i] {
					continue
				}
				famArts[fam] = append(famArts[fam], fam+":"+a)
				for j := range set {
					peers[j] = true
				}
			}
		}
		if len(famArts) == 0 {
			continue
		}
		// §41.3.3: at least two independent new families must hold before any
		// of them contributes; a lone new family never scores.
		newCount := 0
		var loneNew string
		for fam := range famArts {
			if newFamilies[fam] {
				newCount++
				loneNew = fam
			}
		}
		if newCount == 1 {
			delete(famArts, loneNew)
		}
		if len(famArts) == 0 {
			continue
		}
		famSum := 0.0
		families := make([]string, 0, len(famArts))
		var artList []string
		for _, fam := range familyOrder {
			arts, ok := famArts[fam]
			if !ok {
				continue
			}
			famSum += familyWeight[fam]
			families = append(families, fam)
			sort.Strings(arts)
			artList = append(artList, arts...)
		}
		mod := 0.0
		if ep.Surface.Hm != "" {
			mod += modHm
		}
		if ep.Surface.JB || ep.Surface.ST >= 500 {
			mod += modBroken
		}
		if ep.Surface.Nd > 0 && nowDay-ep.Surface.Nd > staleDays {
			mod += modStale
		}
		if mod > modCap {
			mod = modCap
		}
		score := math.Round((famSum+mod)*1000) / 1000
		if score > 1 {
			score = 1
		}
		if score < MarkScore {
			continue
		}
		conf := "medium"
		if score >= HighScore {
			conf = "high"
		}
		sort.Strings(artList)
		prefix := ""
		if newCount >= minNewFamilies {
			prefix = "alg=2\n"
		}
		h := sha1.Sum([]byte(prefix + strings.Join(artList, "\n") + "\npeers=" + strconv.Itoa(len(peers))))
		findings = append(findings, Finding{
			AssetID:    ep.AssetID,
			Port:       ep.Port,
			Scheme:     ep.Scheme,
			Score:      score,
			Confidence: conf,
			Families:   families,
			Peers:      len(peers),
			Digest:     hex.EncodeToString(h[:])[:8],
		})
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Score != findings[j].Score {
			return findings[i].Score > findings[j].Score
		}
		if findings[i].AssetID != findings[j].AssetID {
			return findings[i].AssetID < findings[j].AssetID
		}
		if findings[i].Port != findings[j].Port {
			return findings[i].Port < findings[j].Port
		}
		return findings[i].Scheme < findings[j].Scheme
	})
	if len(findings) > MaxFindingsPerTask {
		findings = findings[:MaxFindingsPerTask]
	}
	return findings
}
