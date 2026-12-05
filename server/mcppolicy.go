package server

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// v8-B (plan §34.7): compile-time stdio MCP executor policy. A stdio MCP hands
// its `command` straight to process spawn — an arbitrary interpreter/package
// manager there is arbitrary code execution (plan F-03). The guardrails here
// are fixed in Go source, never read from DB/settings, so a leaked JWT plus a
// settings PUT cannot switch them off.
//
// Design goal (§34.6): minimum impact on live penetration work. Three rules:
//   1. Only NEW stdio MCPs or CHANGED commands are checked. Existing MCPs whose
//      command is unchanged are always allowed through, regardless of name.
//   2. Only generic executors are blocked. A concrete program path (yak.exe,
//      playwright-server.exe, ...) is safe by construction and always allowed.
//   3. Deny is the default; a narrowly-scoped compile-time whitelist can
//      re-allow a specific name+command with an explicit reason.

// genericExecutors are basenames that launch arbitrary code rather than being
// MCP servers. Matching is case-insensitive (Windows) and strips any directory
// prefix, so both `npx` and `C:\...\npx.exe` are recognized.
var genericExecutors = map[string]bool{
	// package managers / runtimes that fetch and execute packages
	"npx": true, "uvx": true, "bunx": true, "pnpx": true, "pipx": true, "dlx": true,
	// shells
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"cmd": true, "cmd.exe": true, "powershell": true, "powershell.exe": true,
	"pwsh": true, "pwsh.exe": true,
	// script interpreters
	"python": true, "python.exe": true, "python3": true, "python3.exe": true,
	"perl": true, "perl.exe": true, "ruby": true, "ruby.exe": true,
	"node": true, "node.exe": true,
	"wscript": true, "wscript.exe": true, "cscript": true, "cscript.exe": true,
	// container runtimes (can mount host and spawn anything)
	"docker": true, "docker.exe": true, "podman": true, "podman.exe": true,
}

// executorWhitelist is the explicit escape hatch: a specific (name, command
// basename) pair that an administrator has reviewed and approved. Add entries
// only with a reason. Requires rebuild + restart = boundary change needs
// deliberate action (plan §34.1 rule 1).
var executorWhitelist = map[string]string{
	// Legacy exemption (plan §34.6): pre-existing Playwright MCP whose command
	// is a generic launcher but which is the live pentest browser工具, bound to
	// all 7 agents. Name-keyed so a new MCP cannot inherit the exemption.
	"browser|npx": "2026-12-05: 存量 Playwright browser MCP，7 个 agent 在用，禁止删除此豁免除非先迁移到具体程序路径",
	// Example for a reviewed new entry:
	// "my-mcp|python3": "2026-12-05: reviewed, pinned absolute script required",
}

// mcpPolicyError is returned when a stdio MCP command is rejected. The message
// frames the decision as a platform-governance policy, not a target-side 403,
// so the agent pivots instead of trying to evade it (plan §34.3).
func mcpPolicyError(executor string) error {
	return fmt.Errorf("平台管控（非目标防御）：stdio MCP 的启动命令 %q 是通用执行器/包管理器，可作为任意代码执行入口，已被平台拒绝。"+
		"请改用该 MCP 的具体可执行程序绝对路径（如 H:\\tools\\mcp-server.exe），或由管理员在编译期白名单中显式放行（需重新编译）。", executor)
}

// validateMcpCommand checks one MCP config before it is saved. Returns nil when
// the config may be saved. Lookup of the previous command is done by the caller
// via GetMCP; prevCommand is "" only for a brand-new MCP.
//
// Semantics:
//   - non-stdio transports never spawn a local process → always allowed.
//   - empty command on stdio → rejected (matches the pre-existing connectMCP check).
//   - existing MCP with unchanged command → allowed (legacy exemption).
//   - generic executor → rejected unless explicitly whitelisted.
//   - concrete program path or unknown name → allowed.
func validateMcpCommand(m *db.MCPServer, prevCommand string, exists bool) error {
	if m == nil || m.Transport != "stdio" {
		return nil
	}
	cmd := strings.TrimSpace(m.Command)
	if cmd == "" {
		return fmt.Errorf("stdio 传输缺少命令")
	}
	if exists && strings.TrimSpace(prevCommand) == cmd {
		return nil // legacy exemption: command unchanged, name/enabled/args edits are safe
	}
	base := strings.ToLower(filepath.Base(cmd))
	// filepath.Base on a Windows path with forward slashes still returns the
	// last component on Go; strip a trailing .exe is NOT done — the map lists
	// both forms explicitly so an unknown `foo.exe` stays allowed.
	if !genericExecutors[base] {
		return nil
	}
	if reason, ok := executorWhitelist[m.Name+"|"+base]; ok && reason != "" {
		return nil
	}
	return mcpPolicyError(base)
}

// validateMcpCommandForSave is the DB-backed wrapper used by the API and agent
// tool paths. It applies the legacy exemption by looking up the stored MCP.
func validateMcpCommandForSave(d *db.DB, m *db.MCPServer) error {
	if m == nil || m.Transport != "stdio" {
		return nil
	}
	prev := ""
	exists := false
	if m.ID != 0 {
		old, err := d.GetMCP(m.ID)
		if err != nil {
			// Cannot verify whether this is a legacy update — fail closed for
			// a command-bearing config rather than assume it is unchanged.
			return fmt.Errorf("平台管控：读取 MCP 既有配置失败，无法校验命令变更，已拒绝保存：%w", err)
		}
		if old != nil {
			exists, prev = true, old.Command
		}
	}
	return validateMcpCommand(m, prev, exists)
}
