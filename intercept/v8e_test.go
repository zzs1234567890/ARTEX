package intercept

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// v8-E (F-05) tests. Pattern follows v8d_test.go: live dev PG, one isolated
// high-priority rule with a unique marker, cleaned up after. Production golden
// (34 rules) is never modified.

// v8eSetup inserts a rule matching the literal marker V8EMARKER and returns an
// Interceptor with a freshly loaded rule set.
func v8eSetup(t *testing.T) (*Interceptor, *db.DB) {
	t.Helper()
	d := v8dDB(t)
	r, err := d.CreateInterceptRule("v8e-verify-marker", "tool_input", "regex", "V8EMARKER", "deny", "", 9999, true, false, 0, "")
	if err != nil {
		t.Fatalf("insert test rule: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(r.ID) })
	i := New(d)
	i.Invalidate()
	return i, d
}

// TestJSONEscapeBypass is the core v8-E regression: an encoded marker hidden in
// a command tool's input must be caught, while the same encoding on payload
// carriers (WebFetch/Write/Edit) must NOT be deep-decoded (plan §34.4).
func TestJSONEscapeBypass(t *testing.T) {
	i, _ := v8eSetup(t)
	cases := []struct {
		name  string
		tool  string
		input string
		want  bool
	}{
		{"plain marker in Bash", "Bash", `{"command":"echo V8EMARKER"}`, true},
		{"json unicode escape in Bash", "Bash", `{"command":"echo \u00568EMARKER"}`, true},
		{"full json unicode in Bash", "Bash", `{"command":"echo \u0056\u0038\u0045MARKER"}`, true},
		{"url percent encode in Bash", "Bash", `{"command":"echo %56%38%45MARKER"}`, true},
		{"json unicode escape in shell_send", "shell_send", `{"command":"echo \u00568EMARKER"}`, true},
		{"url percent in shell_open", "shell_open", `{"command":"echo %56%38%45MARKER"}`, true},
		{"json escape in WebFetch not decoded", "WebFetch", `{"url":"http://x/\u00568EMARKER"}`, false},
		{"url encode in Write not decoded", "Write", `{"content":"%56%38%45MARKER"}`, false},
		{"plain marker in Write still caught by raw", "Write", `{"content":"V8EMARKER"}`, true},
		{"json escape in Edit not decoded", "Edit", `{"content":"\u00568EMARKER"}`, false},
		{"no marker", "Bash", `{"command":"echo hello"}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := i.Match(c.tool, []byte(c.input))
			if got != c.want {
				t.Fatalf("Match(%s, %s) = %v, want %v", c.tool, c.input, got, c.want)
			}
		})
	}
}

// TestNormalPentestPayloadNotDecoded guards the §34.4 constraint: SQLi/XSS
// bodies on payload carriers must not be deep-decoded into a rule match.
func TestNormalPentestPayloadNotDecoded(t *testing.T) {
	i, _ := v8eSetup(t)
	cases := []struct {
		tool  string
		input string
	}{
		{"WebFetch", `{"url":"http://target/?q=%56%38%45MARKER"}`},
		{"Write", `{"content":"<script>alert('%56%38%45MARKER')</script>"}`},
		{"Edit", `{"content":"UNION SELECT %56%38%45MARKER--"}`},
		{"MultiEdit", `{"edits":[{"new_string":"%56%38%45MARKER"}]}`},
	}
	for _, c := range cases {
		_, got := i.Match(c.tool, []byte(c.input))
		if got {
			t.Fatalf("payload on %s was deep-decoded and falsely matched: %s", c.tool, c.input)
		}
	}
}

func TestMatchCandidatesRawAlwaysFirst(t *testing.T) {
	raw := []byte(`{"command":"echo \u00568EMARKER"}`)
	c := MatchCandidates(raw)
	if len(c) == 0 || c[0] != string(raw) {
		t.Fatalf("candidate[0] must be raw input, got %q", c[0])
	}
	found := false
	for _, s := range c {
		if strings.Contains(s, "V8EMARKER") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no decoded candidate contains V8EMARKER: %+v", c)
	}
}

func TestCommandToolScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"Bash", true}, {"shell_open", true}, {"shell_send", true}, {"shell_close", true},
		{"WebFetch", false}, {"Write", false}, {"Edit", false}, {"MultiEdit", false},
		{"web_search", false}, {"custom_http_tool", false},
	} {
		if got := commandTool(tc.name); got != tc.want {
			t.Fatalf("commandTool(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
