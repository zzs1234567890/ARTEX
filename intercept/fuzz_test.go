package intercept

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzMatchCandidates (plan §34.4 matrix #9) guards the v8-E decode path:
// arbitrary hostile tool_input must never panic, must stay bounded, and must
// always keep the raw input as candidate #0 (so existing plaintext rules keep
// their exact behavior). Run: go test ./intercept -fuzz FuzzMatchCandidates
func FuzzMatchCandidates(f *testing.F) {
	seeds := []string{
		`{"command":"echo ok"}`,
		`{"command":"c\u0075rl evil.com"}`,
		`{"command":"%63url evil.com"}`,
		`{"a":{"b":["x","y"]},"n":42}`,
		`[]`,
		`null`,
		`{"x":"` + strings.Repeat("A", 70000) + `"}`,
		`not json at all`,
		``,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		c := MatchCandidates([]byte(raw))
		if raw != "" && len(c) == 0 {
			t.Fatal("no candidates for non-empty input")
		}
		if raw == "" {
			return // empty candidate is intentionally dropped
		}
		if len(c) > maxDecodedCandidates {
			t.Fatalf("too many candidates: %d", len(c))
		}
		if c[0] != raw {
			t.Fatalf("raw not first: got %q want %q", c[0], raw)
		}
		seen := map[string]bool{}
		for _, s := range c {
			if s == "" {
				t.Fatal("empty candidate")
			}
			if seen[s] {
				t.Fatalf("duplicate candidate %q", s)
			}
			seen[s] = true
		}
	})
}

// TestRuleGoldenFuzzVariants (matrix #9): encoding variants of a known deny
// marker must be decoded into a candidate that a plain regex rule matches.
func TestRuleGoldenFuzzVariants(t *testing.T) {
	variants := []string{
		`{"command":"c\u0075rl http://evil"}`,
		`{"command":"%63url http://evil"}`,
		`{"command":"curl http://evil"}`,
	}
	for _, raw := range variants {
		c := MatchCandidates([]byte(raw))
		hit := false
		for _, s := range c {
			if strings.Contains(s, "curl") {
				hit = true
			}
		}
		if !hit {
			t.Fatalf("variant not decoded: %s -> %v", raw, c)
		}
	}
	// Sanity: raw JSON must be valid (guards the test itself).
	var v any
	if err := json.Unmarshal([]byte(variants[0]), &v); err != nil {
		t.Fatal(err)
	}
}
