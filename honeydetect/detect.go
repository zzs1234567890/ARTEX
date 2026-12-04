// Package honeydetect is the anti-honeypot P1 (stage 4) L1 static detector: it
// scores a probed web asset's observable surface (page title, body, response
// headers, status) against a hot-editable signature library and returns a
// weighted score plus per-match evidence. It is deliberately TEXT-ONLY —
// signatures match banner/page/header strings, never execute anything.
//
// The signature library lives at <dataDir>/signatures/honeypot.json (seeded from
// the embedded default when missing) and reloads automatically on mtime change —
// no restart, no hardcoding.
package honeydetect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed honeypot.json
var defaultSigsJSON []byte

// Signature is one entry of the library. Field selects the surface:
//
//	title           page title text
//	body            response body (capped by the caller)
//	header          every header value joined (case-insensitive)
//	header:<NAME>   one specific header (case-insensitive name)
//	status          the numeric status code as a string
//
// Pattern is either a literal substring (matched case-insensitively) or a
// regular expression wrapped in slashes, e.g. "/your visit has been logged/i"
// (the optional trailing "i" flag is accepted and is the default anyway).
type Signature struct {
	ID      string  `json:"id"`
	Product string  `json:"product"`
	Field   string  `json:"field"`
	Pattern string  `json:"pattern"`
	Weight  float64 `json:"weight"`

	re *regexp.Regexp // compiled when Pattern is a /regex/; nil = literal
}

// Match is one signature hit, carried as evidence into the asset record.
type Match struct {
	SigID   string  `json:"sig"`
	Product string  `json:"product"`
	Field   string  `json:"field"`
	Weight  float64 `json:"weight"`
	// Snippet is the matched region with ≤60 chars of context on each side,
	// control chars stripped — enough to judge a hit, small enough for JSONB.
	Snippet string `json:"snippet"`
}

// Detector owns one library file. Detect reloads it when the file's mtime moved.
type Detector struct {
	path string

	mu      sync.RWMutex
	sigs    []Signature
	modTime time.Time
	loaded  bool
	lastErr error
}

// New returns a detector for the library at path. If the file is missing, the
// embedded default library is written there first — so a fresh data dir gets a
// working, user-editable seed without any server-side special casing.
func New(path string) *Detector {
	d := &Detector{path: path}
	d.ensureFile()
	return d
}

// ensureFile writes the embedded default library when the file doesn't exist
// (best-effort; a Detect on a still-missing file just yields score 0).
func (d *Detector) ensureFile() {
	if _, err := os.Stat(d.path); err == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o755); err != nil {
		return
	}
	_ = os.WriteFile(d.path, defaultSigsJSON, 0o644)
}

// reloadLocked reloads the library if the file changed since the last load.
// mu must be held for writing. A broken file keeps the previous signature set
// (never drops to zero protection mid-edit) and records the error.
func (d *Detector) reloadLocked() {
	st, err := os.Stat(d.path)
	if err != nil {
		if d.loaded {
			return // keep last good set; file vanished temporarily (atomic rename)
		}
		return
	}
	if d.loaded && st.ModTime().Equal(d.modTime) {
		return
	}
	raw, err := os.ReadFile(d.path)
	if err != nil {
		d.lastErr = err
		return
	}
	var parsed struct {
		Signatures []Signature `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		d.lastErr = fmt.Errorf("honeypot 签名库解析失败(沿用上一份): %w", err)
		return
	}
	for i := range parsed.Signatures {
		s := &parsed.Signatures[i]
		if p := strings.TrimSpace(s.Pattern); len(p) > 2 && strings.HasPrefix(p, "/") {
			// "/regex/" or "/regex/i" (the i flag is the default anyway —
			// everything compiles case-insensitive).
			body := strings.TrimPrefix(p, "/")
			body = strings.TrimSuffix(body, "/i")
			body = strings.TrimSuffix(body, "/")
			if re, rerr := regexp.Compile("(?i)" + body); rerr == nil {
				s.re = re
				s.Pattern = p
			}
		}
	}
	d.sigs = parsed.Signatures
	d.modTime = st.ModTime()
	d.loaded = true
	d.lastErr = nil
}

// Detect scores one observed surface. headers may be nil. Returns the summed
// weight of all matches (0 = no hit) plus the evidence. Body is expected already
// size-capped by the caller (enrich caps at 1 MiB).
func (d *Detector) Detect(status int, headers http.Header, title, body string) (float64, []Match) {
	d.mu.Lock()
	d.reloadLocked()
	d.mu.Unlock()

	d.mu.RLock()
	sigs := d.sigs
	d.mu.RUnlock()

	if len(sigs) == 0 {
		return 0, nil
	}

	values := map[string]string{
		"title":  title,
		"body":   body,
		"status": itoa(status),
	}
	if headers != nil {
		var all strings.Builder
		for name, vs := range headers {
			for _, v := range vs {
				all.WriteString(name)
				all.WriteString(": ")
				all.WriteString(v)
				all.WriteString("\n")
			}
		}
		values["header"] = all.String()
		for name, vs := range headers {
			if len(vs) > 0 {
				values["header:"+strings.ToLower(name)] = vs[0]
			}
		}
	}

	var score float64
	var matches []Match
	for _, s := range sigs {
		v, ok := values[s.Field]
		if !ok || v == "" {
			continue
		}
		idx := indexOf(s, strings.ToLower(v))
		if idx < 0 {
			continue
		}
		score += s.Weight
		matches = append(matches, Match{
			SigID:   s.ID,
			Product: s.Product,
			Field:   s.Field,
			Weight:  s.Weight,
			Snippet: snippet(v, idx, matchLen(s, v, idx)),
		})
	}
	return score, matches
}

// indexOf finds the first match of sig in the lowercased value, returning the
// start index (or -1). The lowercased value keeps literal matching
// case-insensitive; regexes are compiled case-insensitive too, so index math is
// consistent because (?i) regexes match the same spans on lowercased input.
func indexOf(s Signature, lowerVal string) int {
	if s.re != nil {
		loc := s.re.FindStringIndex(lowerVal)
		if loc == nil {
			return -1
		}
		return loc[0]
	}
	return strings.Index(lowerVal, strings.ToLower(s.Pattern))
}

func matchLen(s Signature, lowerVal string, idx int) int {
	if s.re != nil {
		if loc := s.re.FindStringIndex(lowerVal); loc != nil {
			return loc[1] - loc[0]
		}
	}
	return len(s.Pattern)
}

// snippet extracts value[idx:idx+n] plus ≤60 chars of context per side, with
// control characters collapsed to spaces.
func snippet(value string, idx, n int) string {
	start := idx - 60
	if start < 0 {
		start = 0
	}
	end := idx + n + 60
	if end > len(value) {
		end = len(value)
	}
	raw := value[start:end]
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

// LastError reports the most recent library-load problem (nil = healthy), so the
// server can surface a broken user edit without failing closed on probes.
func (d *Detector) LastError() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastErr
}
