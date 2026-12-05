package server

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// logDegrade is a single choke point for the fail-closed path so ops can alert
// on a tools-table outage: every degrade logs the agent and the SQL error.
func logDegrade(agentKey string, err error) {
	log.Printf("[tools] v8-C ListTools 失败 → fail-closed 降级 (agent=%s): %v", agentKey, err)
}

// v8-C (plan §34.2 F-06): ListTools fail-closed.
//
// Design note — why a DENY snapshot, not an allow/tool-list snapshot:
//   - CoreTool instances carry per-run state (meteredTool.RunInfo: TaskID /
//     IntentID / SessionID). Caching instances would leak state across tasks.
//   - An allow-list would freeze the tool surface at snapshot time, so every
//     tool added later (MCP, custom tool, new builtin) would silently vanish
//     from the degraded set — unacceptable given "future tools must keep working".
//   - The real fail-open hole is narrow: a row that the DB says "disabled or
//     not bound to this agent" gets resurrected when ListTools errors. Remembering
//     only those DROP decisions closes exactly that hole and nothing else.
//
// A new tool has no row yet (MCP/skill/host) or is enabled+bound — either way it
// is absent from `denied`, so the degraded path passes it through unchanged.
// The moment it is disabled/unbound, the next successful parse adds it to `denied`
// and the degraded path keeps refusing it. No code change needed per new tool.

type toolSnapshot struct {
	// denied: tool keys the DB last said to drop for this agent
	// (row.Enabled == false || !contains(row.Agents, agentKey)).
	denied map[string]bool
	// interactiveShell: whether this agent had shell_* tools injected on the
	// last successful parse. Replayed on degrade so shell_open/shell_send
	// (both in intercept_enabled_tools) survive a tools-table outage.
	interactiveShell bool
}

var (
	toolSnapMu sync.RWMutex
	toolSnaps  = make(map[string]*toolSnapshot)
)

// clone returns an immutable copy so callers can read without holding the lock.
func (s *toolSnapshot) clone() *toolSnapshot {
	if s == nil {
		return nil
	}
	c := &toolSnapshot{interactiveShell: s.interactiveShell}
	if len(s.denied) > 0 {
		c.denied = make(map[string]bool, len(s.denied))
		for k, v := range s.denied {
			c.denied[k] = v
		}
	}
	return c
}

func snapshotFor(agentKey string) *toolSnapshot {
	toolSnapMu.RLock()
	s := toolSnaps[agentKey]
	toolSnapMu.RUnlock()
	return s.clone()
}

// computeDenied derives the drop set for one agent from a successful row list.
// Mirrors exactly the ToolResolve success-path conditions (§ assembly.go).
func computeDenied(rows []*db.Tool, agentKey string) map[string]bool {
	denied := make(map[string]bool)
	for _, row := range rows {
		if !row.Enabled || !contains(row.Agents, agentKey) {
			denied[row.Key] = true
		}
	}
	return denied
}

func updateDenied(agentKey string, rows []*db.Tool) {
	denied := computeDenied(rows, agentKey)
	toolSnapMu.Lock()
	s := toolSnaps[agentKey]
	if s == nil {
		s = &toolSnapshot{}
		toolSnaps[agentKey] = s
	}
	s.denied = denied
	toolSnapMu.Unlock()
}

func updateInteractiveShell(agentKey string, on bool) {
	toolSnapMu.Lock()
	s := toolSnaps[agentKey]
	if s == nil {
		s = &toolSnapshot{}
		toolSnaps[agentKey] = s
	}
	s.interactiveShell = on
	toolSnapMu.Unlock()
}

// seedSnapshots pre-warms every known agent from a live table at wire-up time,
// so the very first tool assembly after boot is already fail-closed. A failure
// here is non-fatal: the first successful parse will build the snapshot anyway.
func seedSnapshots(pg *db.DB) {
	rows, err := pg.ListTools()
	if err != nil || len(rows) == 0 {
		return
	}
	agents, err := pg.ListAgents()
	if err != nil {
		return
	}
	for _, a := range agents {
		updateDenied(a.Key, rows)
		updateInteractiveShell(a.Key, a.InteractiveShell)
	}
}

// degradedTools replays the last verified DROP decisions onto the live base.
// The live `tools` argument already includes this call's MCP/skill/host tools
// (wired in ToolAugment) and every future tool — none of them are in `denied`
// unless the DB explicitly disabled them, so nothing new is lost.
//
// When no snapshot exists (cold boot before the first successful parse) we let
// the live base through unchanged: a code-only minimal set would strip domain
// tools (report_finding/insert_assets/…) and break the pentest chain, which
// §34.6 forbids. This window is closed in practice by seedSnapshots at boot.
func degradedTools(agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	s := snapshotFor(agentKey)
	out := make([]actool.CoreTool, 0, len(tools)+5)
	for _, t := range tools {
		if s != nil && s.denied[t.Name()] {
			continue
		}
		out = append(out, t)
	}
	if s != nil && s.interactiveShell && !actool.InteractiveShellDisabled() {
		// Replay the interactive-shell injection done on the success path.
		have := make(map[string]bool, len(out))
		for _, t := range out {
			have[t.Name()] = true
		}
		for _, st := range actool.ShellSessionTools() {
			if !have[st.Name()] {
				out = append(out, st)
			}
		}
	}
	return out
}

// resolveCtx is the seam used by makeToolResolve to obtain a tool-table reader.
type toolTableReader func() ([]*db.Tool, error)

// makeToolResolve builds the ToolResolve hook with an injectable reader so the
// fail-closed branch is unit-testable without taking down PostgreSQL.
func makeToolResolve(pg *db.DB, domainReg map[string]actool.CoreTool, bashNote string, readTools toolTableReader) func(context.Context, string, []actool.CoreTool) []actool.CoreTool {
	return func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		rows, err := readTools()
		if err != nil {
			logDegrade(agentKey, err)
			return degradedTools(agentKey, tools)
		}
		// A successful, non-empty read refreshes the verified snapshot. An empty
		// table is treated as success (keep last snapshot) — an accidental table
		// truncation must not wipe our drop decisions either.
		if len(rows) > 0 {
			updateDenied(agentKey, rows)
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		runInfo := agent.RunInfoFrom(ctx)
		resolve := func(t actool.CoreTool, row *db.Tool) actool.CoreTool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Name()]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled || !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list (Auto/custom agents whose base only has DefaultTools).
		if len(domainReg) > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Name()] = true
			}
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, agentKey) || inList[row.Key] {
					continue
				}
				inst, ok := domainReg[row.Key]
				if !ok {
					continue
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" rows are environment declarations
		// appended to Bash's description, not callable tools.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		if len(shellHints) > 0 {
			note := "\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n" + strings.Join(shellHints, "\n")
			for i, t := range out {
				if t.Name() == "Bash" {
					out[i] = agent.DecorateTool(t, t.Description()+note, t.InputSchema())
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag.
		if !actool.InteractiveShellDisabled() {
			if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.InteractiveShell {
				updateInteractiveShell(agentKey, true)
				out = append(out, actool.ShellSessionTools()...)
				for i, t := range out {
					if t.Name() == "Bash" {
						out[i] = agent.DecorateTool(t, t.Description()+bashNote, t.InputSchema())
						break
					}
				}
			} else {
				updateInteractiveShell(agentKey, false)
			}
		}
		return out
	}
}
