package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// §34.2 / TestPlatformToolCannotBypass: the compile-time table must cover every
// platform-surface tool key the Auto agent gets bound by default, and must not
// accidentally swallow ordinary pentest tools.
func TestPlatformToolPolicyTable(t *testing.T) {
	want := []string{
		"create_mcp", "update_mcp", "delete_mcp",
		"create_custom_tool", "update_custom_tool",
		"create_skill", "update_skill_file", "delete_assets_by_host",
	}
	for _, name := range want {
		if !PlatformToolDecision(name) {
			t.Errorf("platform tool %q missing from compile-time policy", name)
		}
	}
	for _, name := range []string{
		"Bash", "shell_open", "shell_send", "report_finding", "record_fact",
		"insert_assets", "add_hint", "curl", "http_request", "create_mcp_extra",
	} {
		if PlatformToolDecision(name) {
			t.Errorf("ordinary tool %q wrongly gated as platform tool", name)
		}
	}
}

// Without an interceptor there is no approval channel: platform tools fail
// closed (blocked), while ordinary tools still pass — the §34.6 constraint that
// the pentest main chain gains no new blocking.
func TestPlatformToolFailClosedWithoutInterceptor(t *testing.T) {
	g := New()
	call := func(tool string, in any) (bool, string) {
		b, _ := json.Marshal(in)
		blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), tool, b)
		return blocked, msg
	}
	for _, tool := range []string{"create_mcp", "create_skill", "delete_assets_by_host"} {
		blocked, msg := call(tool, map[string]any{"name": "x"})
		if !blocked {
			t.Errorf("%s: platform tool must be blocked without approval channel", tool)
		}
		if len(msg) < 10 {
			t.Errorf("%s: block should carry a platform-governance message", tool)
		}
	}
	// Ordinary pentest tools must stay untouched.
	for _, tc := range []struct {
		tool string
		in   any
	}{
		{"Bash", map[string]string{"command": "curl https://acme.com/"}},
		{"report_finding", map[string]string{"summary": "x"}},
	} {
		if blocked, _ := call(tc.tool, tc.in); blocked {
			t.Errorf("%s: ordinary tool must not be blocked by platform gate", tc.tool)
		}
	}
}

// The old path let any tool absent from intercept_enabled_tools straight
// through (`!IsToolEnabled -> allow`). Platform tools are absent by design, so
// without the short-circuit an already-cancelled context would still pass.
// With the short-circuit, the gate sees the cancelled context first and blocks
// before any whitelist check. Uses an interceptor with no DB: the cancellation
// path never reaches HandleAsk, so no database is touched.
func TestPlatformToolNotBypassedByWhitelist(t *testing.T) {
	g := NewWithInterceptor(intercept.New(nil))
	b, _ := json.Marshal(map[string]any{"name": "stdio-test"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	blocked, _, _ := g.Hooks().PreToolUse(ctx, "create_mcp", b)
	if !blocked {
		t.Error("create_mcp on a cancelled context must block, not fall through to whitelist bypass")
	}
}
