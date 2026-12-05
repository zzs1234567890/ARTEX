package guard

// v8-A (plan §34.2): compile-time short-circuit table for platform-surface
// tools. These tools change the tool surface itself (MCP servers, custom tools,
// skills, global asset deletion). The upstream guard evaluated intercept rules
// only for tools in intercept_enabled_tools; platform tools are NOT in that
// list, so `!IsToolEnabled -> return` let them bypass the rule engine entirely.
//
// This table is fixed in Go source: changing it requires a rebuild + restart.
// It is never read from DB/settings, so a leaked JWT plus one PUT /api/settings
// cannot switch the boundary off (plan §34.1 rule 1).
//
// Scope note (§34.6): these keys are bound to the Auto agent only; the
// worker/pentest main chain has no binding, so gating them adds no blocking to
// an active penetration run.
var platformToolPolicy = map[string]bool{
	"create_mcp":           true,
	"update_mcp":           true,
	"delete_mcp":           true,
	"create_custom_tool":   true,
	"update_custom_tool":   true,
	"create_skill":         true,
	"update_skill_file":    true,
	"delete_assets_by_host": true,
}

// PlatformToolDecision reports whether name is a platform-surface tool that
// must pass human approval before the rule engine is reached.
func PlatformToolDecision(name string) bool {
	return platformToolPolicy[name]
}
