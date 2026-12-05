// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	budget      atomic.Pointer[TaskBudget] // optional task token budget (nil = off)
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// 任务 token 预算（阶段 3）：耗尽后仅放行写回类工具，执行类一律拒绝——
	// 模型失去执行手段但保留 checkpoint 手段，自然输出总结后正常收尾（软收尾，
	// 不硬杀）。检查放在一切策略之前：超限后连 DB 规则的 ask 也不再打扰。
	if g.budgetExhausted() && !writeBackTools[ev.ToolName] {
		msg := fmt.Sprintf("平台管控：任务 token 预算已耗尽（%s，input+output 口径）。执行类工具已全部停用，仅允许 record_fact / report_finding / insert_assets / add_hint 写回。请立即把你已识别但还没写回的内容写回，然后输出一句话总结结束。",
			g.budgetStatus())
		return g.block(ev.ToolName, "task-token-budget: "+msg, "")
	}
	// v8-A (plan §34.2): platform-surface tools short-circuit before the
	// IsToolEnabled check. They are not in intercept_enabled_tools, so the
	// upstream path `!IsToolEnabled -> allow` let an agent reconfigure its own
	// tool surface (create_mcp / custom tools / skills / global asset deletion)
	// without the rule engine ever seeing the call. Compile-time policy, not
	// DB config: a leaked JWT + settings PUT cannot switch this off.
	if PlatformToolDecision(ev.ToolName) {
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		if g.interceptor == nil {
			// No approval channel exists — fail closed rather than let a
			// platform-configuration call through ungated.
			return g.block(ev.ToolName, systemBlockMessage("平台管控：平台配置类工具需要人工审批通道，当前部署未启用拦截，已拒绝。"), "")
		}
		dec := intercept.Decision{
			Action:   "ask",
			RuleName: "platform-tool-baseline",
			Message:  "平台配置变更审批：该工具会改变平台工具面本身（MCP/工具/Skill/全局资产），确认是你本人授权的配置操作再批准。批准仅表示允许进入规则引擎，不豁免后续规则。",
		}
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（平台配置类工具）"), "")
		}
		// Approval is not a bypass: fall through to hardpolicy / scanSecrets /
		// applyIntercept so deny rules still get a say.
	}
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	// 1B hardpolicy：代码级不可禁用策略，先于 DB 规则评估——DB 规则被全部删除
	// 也拦得住"传输+执行组合"与"密钥外发"两类主干。命中直接 block（block 内部
	// 自带审计记录），不进 applyIntercept。
	if cmd != "" {
		if id, hit := hardDeny(normalizeCmd(cmd)); hit {
			return g.block(ev.ToolName, systemBlockMessage("平台管控：命中代码级安全策略（"+id+"），已拦截。"), cmd)
		}
		// 代码级 ask（v6 §29.4.2）：UA/指纹一致性纪律。命中交人工审批——批准后
		// 不直接放行，继续落到下方 DB 规则评估（deny 规则仍有机会拦）；interceptor
		// 未接线的部署（guard 单独运行）退化为放行+审计留痕。审计只在退化放行时
		// 单独记录：拒绝走 block（自带审计）、批准走下方主流程 allow，避免重复条目。
		if id, hit := hardAskUA(normalizeCmd(cmd)); hit {
			if g.interceptor == nil {
				g.record(ev.ToolName, "allow", "hardpolicy-ua-ask (no interceptor, auto-allowed): "+id, cmd)
			} else {
				if ctx.Err() != nil {
					return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
				}
				dec := intercept.Decision{
					Action:   "ask",
					RuleName: "hardpolicy-" + id,
					Message:  "UA/指纹一致性审查：给非浏览器工具挂浏览器 UA 本身是蜜罐触发器（规划 §29.4），确认确实需要伪装再批准。",
				}
				if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
					return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（UA 伪装审查未批准）"), "")
				}
			}
		}
	}
	if scanSecrets(string(ev.Input)) {
		return g.block(ev.ToolName, systemBlockMessage("平台管控：检测到密钥外发行为，已拦截。"), cmd)
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	// Platform tools are deliberately outside intercept_enabled_tools (that is
	// why they bypassed rules upstream). v8-A: after human approval they still
	// enter rule evaluation so any tool-scoped deny rule can veto them — approval
	// grants access to the engine, not a bypass of it.
	if !g.interceptor.IsToolEnabled(ev.ToolName) && !PlatformToolDecision(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
