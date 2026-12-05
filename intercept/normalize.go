package intercept

// v8-E (F-05, plan §34.x): DB rules match tool_input as raw bytes, so a payload
// can hide a forbidden command behind JSON \u escapes or URL percent-encoding:
// the raw bytes contain "\u0063url" while the tool actually receives "curl".
// MatchCandidates exposes the decoded forms so a rule sees what will be executed.
//
// Scope discipline (plan §34.4 hard constraint): decoded candidates are ONLY
// consumed for command-class tools (Bash / shell_*). WebFetch / Write / Edit
// carry pentest payloads (SQLi/XSS bodies) that legitimately contain encoded
// strings — deep-decoding those would mis-fire and break live penetration work.
// The raw form is always candidate #0, so every existing rule keeps its exact
// plaintext behavior; decoding only ADDS chances to catch an encoded bypass.

import (
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf16"
)

// conservative caps: a tool input is normally small; bound work so a hostile
// input cannot make rule evaluation expensive, and keep candidate count low.
const (
	maxDecodedCandidates = 24
	maxDecodedLeafLen    = 64 << 10 // 64 KiB per leaf
)

// commandTool reports whether decoded candidates should be considered for this
// tool. Only the command-execution surface gets deep decoding. Pentest payload
// carriers (WebFetch/Write/Edit/MultiEdit) and everything else stay raw-only.
func commandTool(toolName string) bool {
	if toolName == "Bash" {
		return true
	}
	return strings.HasPrefix(toolName, "shell_")
}

// MatchCandidates returns the subjects a tool_input rule should be tested against.
// Element 0 is always the raw input verbatim (backward-compatible). The rest are:
//   - every JSON string leaf, decoded (this resolves \uXXXX escapes),
//   - a URL-decoded form of each leaf (both QueryUnescape and a %-only pass),
//   - the raw input itself URL-decoded.
// Duplicates and empty strings are dropped. Results are bounded.
func MatchCandidates(raw []byte) []string {
	out := make([]string, 0, 4)
	seen := make(map[string]bool, 8)
	add := func(s string) {
		if s == "" || seen[s] || len(out) >= maxDecodedCandidates {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	rawStr := string(raw)
	add(rawStr)

	// URL-decoded forms of the whole input (catches a fully percent-encoded blob).
	for _, d := range urlDecodeForms(rawStr) {
		add(d)
	}

	// Deep-decode JSON: collect every string leaf with escapes resolved.
	var v any
	dec := json.NewDecoder(strings.NewReader(rawStr))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return out
	}
	collectLeaves(v, 0, add)
	return out
}

// collectLeaves walks a decoded JSON value and feeds every string leaf to add.
// json.Decoder already resolves \uXXXX into real runes; surrogate pairs arrive
// as an invalid single rune in rare cases — normalize them explicitly too.
func collectLeaves(v any, depth int, add func(string)) {
	if depth > 8 {
		return
	}
	switch x := v.(type) {
	case string:
		if len(x) > maxDecodedLeafLen {
			return
		}
		add(x)
		if fixed := normalizeSurrogates(x); fixed != x {
			add(fixed)
		}
		for _, d := range urlDecodeForms(x) {
			add(d)
		}
	case map[string]any:
		for _, child := range x {
			collectLeaves(child, depth+1, add)
		}
	case []any:
		for _, child := range x {
			collectLeaves(child, depth+1, add)
		}
	}
}

// urlDecodeForms returns distinct URL-decoded variants of s. QueryUnescape also
// turns '+' into space; a second %-only pass covers payloads where '+' is literal.
func urlDecodeForms(s string) []string {
	if !strings.Contains(s, "%") && !strings.Contains(s, "+") {
		return nil
	}
	var out []string
	if d, err := url.QueryUnescape(s); err == nil && d != s {
		out = append(out, d)
	}
	// percent-only pass: replace '+' back to its literal before decoding.
	literalPlus := strings.ReplaceAll(s, "+", "%2B")
	if d, err := url.QueryUnescape(literalPlus); err == nil && d != s && d != literalPlus {
		out = append(out, d)
	}
	return out
}

// normalizeSurrogates repairs a lone UTF-16 high/low surrogate pair that can
// surface when a JSON string mixes escapes. json.Unmarshal normally handles
// pairs, so this is a no-op for well-formed input and only guards the edge case.
func normalizeSurrogates(s string) string {
	for _, r := range s {
		if utf16.IsSurrogate(r) {
			// Attempt to pair with the next rune is handled by encoding/json already;
			// if we see one here it is unpaired. Replace to avoid regex surprises.
			return strings.Map(func(r rune) rune {
				if utf16.IsSurrogate(r) {
					return utf16.DecodeRune(r, r)
				}
				return r
			}, s)
		}
	}
	return s
}
