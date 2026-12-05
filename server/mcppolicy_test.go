package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// §34.7 / TestStdioMcpRejected: generic executors are refused as stdio MCP
// commands; concrete program paths and non-stdio transports are untouched.
func TestStdioMcpRejected(t *testing.T) {
	for _, cmd := range []string{
		"npx", "uvx", "bunx", "pnpx", "pipx", "dlx",
		"sh", "bash", "zsh", "dash",
		"python", "python3", "perl", "ruby", "node",
		"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
		"wscript", "cscript", "docker", "podman",
		`C:\Tools\node.exe`, "C:/Tools/python.exe",
	} {
		m := &db.MCPServer{Name: "new-mcp-" + cmd, Transport: "stdio", Command: cmd}
		if err := validateMcpCommand(m, "", false); err == nil {
			t.Errorf("stdio command %q should be rejected", cmd)
		} else if !strings.Contains(err.Error(), "平台管控") {
			t.Errorf("stdio command %q rejection lost governance framing: %v", cmd, err)
		}
	}
	// Concrete programs (the live yakit MCP) and non-stdio transports pass.
	for _, tc := range []struct {
		name, transport, cmd string
	}{
		{"yakit", "stdio", `H:\yakit\yakit-projects\yak-engine\yak.exe`},
		{"ytray", "http", ""},
		{"sse-tool", "sse", "npx"}, // no local process spawn
		{"custom", "stdio", "H:/tools/playwright-mcp-server.exe"},
	} {
		m := &db.MCPServer{Name: tc.name, Transport: tc.transport, Command: tc.cmd}
		if err := validateMcpCommand(m, "", false); err != nil {
			t.Errorf("%s/%s cmd=%q should be allowed, got %v", tc.transport, tc.name, tc.cmd, err)
		}
	}
}

// Legacy exemption: an existing MCP whose command is unchanged passes even if
// the command is a generic executor (browser|npx). Changing the command to a
// different generic executor is refused — name/enabled/args edits are safe.
func TestStdioMcpLegacyExempt(t *testing.T) {
	legacy := &db.MCPServer{Name: "browser", Transport: "stdio", Command: "npx"}
	if err := validateMcpCommand(legacy, "npx", true); err != nil {
		t.Errorf("unchanged legacy command must pass: %v", err)
	}
	changed := &db.MCPServer{Name: "browser", Transport: "stdio", Command: "bash"}
	if err := validateMcpCommand(changed, "npx", true); err == nil {
		t.Error("changing a legacy command to another generic executor must be refused")
	}
	// A brand-new MCP named differently must not inherit the exemption.
	fresh := &db.MCPServer{Name: "browser2", Transport: "stdio", Command: "npx"}
	if err := validateMcpCommand(fresh, "", false); err == nil {
		t.Error("new MCP with npx must be refused")
	}
}

// Compile-time whitelist: only the exact reviewed name|executor pair passes.
func TestStdioMcpWhitelist(t *testing.T) {
	listed := &db.MCPServer{Name: "browser", Transport: "stdio", Command: "npx"}
	if err := validateMcpCommand(listed, "", false); err != nil {
		t.Errorf("reviewed whitelist entry must pass: %v", err)
	}
	unlisted := &db.MCPServer{Name: "unreviewed", Transport: "stdio", Command: "npx"}
	if err := validateMcpCommand(unlisted, "", false); err == nil {
		t.Error("unreviewed MCP must not inherit the whitelist")
	}
}

func TestStdioMcpEmptyCommand(t *testing.T) {
	m := &db.MCPServer{Name: "empty", Transport: "stdio", Command: "   "}
	if err := validateMcpCommand(m, "", false); err == nil {
		t.Error("empty stdio command must be refused")
	}
}
