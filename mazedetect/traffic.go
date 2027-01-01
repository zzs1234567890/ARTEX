package mazedetect

// §41 P2 passive traffic evidence (suspect.js checks #11/#12).
// Pure function: takes already-recorded traffic exchanges and the task's
// authorized host set, returns compact "hits/total" ratio buckets. It never
// performs network requests and never reads hosts outside the allowlist.

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// scanWords mirrors Trapman suspect.js WORDS (no active probing here).
var scanWords = []string{
	"/logs/", "/admin", "/backup/", "/internal", "/status",
	"/reports", "/export", "/config", "/debug/", "/api/v2",
}

// TrafficExchange is the minimal recorded HTTP exchange needed for passive
// evidence. RespBody may be truncated by the caller (first 4KB is enough).
type TrafficExchange struct {
	Host     string
	Path     string
	Method   string
	Status   int
	RespBody []byte
}

// PassiveEvidence holds the two §41 P2 passive buckets.
type PassiveEvidence struct {
	HostN404 map[string]string // host -> "hits/total", empty when no samples
	Hit      string            // task-level scan-word "hits/total", empty when total<8
}

var commonStaticExt = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true,
	".gif": true, ".svg": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".map": true, ".webp": true, ".mp4": true, ".zip": true,
}

var commonRootPaths = map[string]bool{
	"/": true, "/health": true, "/version": true, "/metrics": true,
	"/favicon.ico": true, "/robots.txt": true, "/sitemap.xml": true,
	"/login": true, "/logout": true, "/.well-known/openid-configuration": true,
}

var nonsenseMarkers = []string{
	"no-such", "nosuch", "nonexist", "not-found", "notfound", "does-not-exist",
	"random", "probe", "missing", "nope", "zzz", "000000", "ffffffff",
}

// ExtractTrafficEvidence computes n404/hit buckets only for allowedHosts.
func ExtractTrafficEvidence(exchanges []TrafficExchange, allowedHosts map[string]bool) PassiveEvidence {
	var out PassiveEvidence
	out.HostN404 = make(map[string]string)
	if len(allowedHosts) == 0 || len(exchanges) == 0 {
		return out
	}
	normHost := func(h string) string {
		h = strings.ToLower(strings.TrimSpace(h))
		if u, err := url.Parse("http://" + h); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
		return h
	}
	allowed := make(map[string]bool, len(allowedHosts))
	for h := range allowedHosts {
		if n := normHost(h); n != "" {
			allowed[n] = true
		}
	}

	// Count path frequency across allowed hosts to identify low-popularity paths.
	pathFreq := make(map[string]int)
	filtered := make([]TrafficExchange, 0, len(exchanges))
	for _, e := range exchanges {
		h := normHost(e.Host)
		if !allowed[h] {
			continue
		}
		p := cleanTrafficPath(e.Path)
		e.Host, e.Path = h, p
		filtered = append(filtered, e)
		if p != "" {
			pathFreq[p]++
		}
	}
	if len(filtered) == 0 {
		return out
	}

	// 1) n404: random/low-popularity paths returning 200 with a body different
	// from the host's normal 404 page.
	normal404 := make(map[string]string)
	counts404 := make(map[string]map[string]int)
	for _, e := range filtered {
		if e.Status == 404 {
			h := bodyHashPrefix(e.RespBody)
			if counts404[e.Host] == nil {
				counts404[e.Host] = make(map[string]int)
			}
			counts404[e.Host][h]++
			if counts404[e.Host][h] > counts404[e.Host][normal404[e.Host]] {
				normal404[e.Host] = h
			}
		}
	}
	global404 := ""
	globalMax := 0
	byHash := make(map[string]int)
	for _, m := range counts404 {
		for h, c := range m {
			byHash[h] += c
			if byHash[h] > globalMax {
				globalMax, global404 = byHash[h], h
			}
		}
	}
	type counter struct{ hits, total int }
	n404 := make(map[string]*counter)
	for _, e := range filtered {
		if !isLowPopularityPath(e.Path, pathFreq[e.Path]) {
			continue
		}
		c := n404[e.Host]
		if c == nil {
			c = &counter{}
			n404[e.Host] = c
		}
		c.total++
		if e.Status == 200 && len(e.RespBody) > 0 {
			ref := normal404[e.Host]
			if ref == "" {
				ref = global404
			}
			if bodyHashPrefix(e.RespBody) != ref {
				c.hits++
			}
		}
	}
	for h, c := range n404 {
		if c.total > 0 {
			out.HostN404[h] = strconv.Itoa(c.hits) + "/" + strconv.Itoa(c.total)
		}
	}

	// 2) hit: scan-word paths answered with 200/301 (denominator ≥8).
	var total, hits int
	for _, e := range filtered {
		if !isScanWordPath(e.Path) {
			continue
		}
		total++
		if e.Status == 200 || e.Status == 301 {
			hits++
		}
	}
	if total >= 8 {
		out.Hit = strconv.Itoa(hits) + "/" + strconv.Itoa(total)
	}
	return out
}

func bodyHashPrefix(body []byte) string {
	if len(body) > 2048 {
		body = body[:2048]
	}
	if len(body) == 0 {
		return ""
	}
	return hashHex16(string(body))
}

func cleanTrafficPath(raw string) string {
	if raw == "" {
		return ""
	}
	p := raw
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		if u, err := url.Parse(p); err == nil {
			p = u.Path
		}
	} else if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimSpace(p)
	if len(p) > 256 {
		p = p[:256]
	}
	return p
}

func isScanWordPath(path string) bool {
	for _, w := range scanWords {
		if path == strings.TrimSuffix(w, "/") || strings.HasPrefix(path, w) || strings.Contains(path, w) {
			return true
		}
	}
	return false
}

// isLowPopularityPath intentionally excludes root/static/common API paths and
// anything seen more than twice; extraction is conservative because a real
// SPA catch-all could otherwise be mistaken for a soft-404 honeypot.
func isLowPopularityPath(path string, freq int) bool {
	if path == "" || freq > 2 || commonRootPaths[path] {
		return false
	}
	lower := strings.ToLower(path)
	if strings.HasPrefix(lower, "/_next/") || strings.HasPrefix(lower, "/api/v1/") ||
		strings.HasPrefix(lower, "/v1/") || strings.HasPrefix(lower, "/v2/") ||
		strings.HasPrefix(lower, "/oauth") || strings.HasPrefix(lower, "/.well-known/") {
		return false
	}
	seg := path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		seg = path[i+1:]
	}
	if i := strings.LastIndexByte(seg, '.'); i >= 0 && commonStaticExt[strings.ToLower(seg[i:])] {
		return false
	}
	for _, m := range nonsenseMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	// UUID / long hex / long mixed alphanumeric random-looking segment.
	if len(seg) >= 16 {
		digits, letters := 0, 0
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= '0' && c <= '9':
				digits++
			case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
				letters++
			}
		}
		if digits+letters == len(seg) && digits >= 4 && letters >= 4 {
			return true
		}
	}
	return false
}

// SortedAllowedHosts returns a deterministic host slice (used by callers to
// build bounded SQL IN clauses).
func SortedAllowedHosts(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for h := range m {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
