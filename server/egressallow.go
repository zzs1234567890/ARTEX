package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressallow"
	"github.com/Autumn-27/artex/honeypotrules"
	"github.com/Autumn-27/artex/notify"
)

// Settings keys for the v9-A outbound allowlist gate (§35). Mode is one of
// off/observe/enforce (default off — zero impact on existing pentests); hosts is
// a comma-separated tool-source allowlist (pip/npm mirrors, LLM API host, …).
// Task target hosts come from assets (db.AllAssetHosts), merged at rebuild time.
const (
	settingEgressAllowMode  = "egress_allow_mode"
	settingEgressAllowHosts = "egress_allow_hosts"

	// v9-A3-4 (§36.5): violation alert policy. "enforce" (default) notifies on
	// enforce hits only; "always" also notifies on observe hits (false-positive
	// baseline visibility); "off" silences. Alerts reuse the user's configured
	// notification channels (email first per the NVD-alert workflow).
	settingEgressViolationNotify = "egress_violation_notify"

	// §37.3 quick win #2: built-in wpsec-Pro honeypot egress rules. "on"
	// (default) — the rule set is non-configurable content-wise; this key is
	// only a kill switch for false positives (rollback without a rebuild).
	settingEgressHoneypotRules = "egress_honeypot_rules"

	v9NotifyThrottle = 10 * time.Minute
)

// egressAllowState is the hot-swappable gate state. The Policy is immutable;
// a settings change rebuilds a fresh one and atomically swaps it in.
type egressAllowState struct {
	policy atomic.Pointer[egressallow.Policy]
	// toolAllow is the tool-source-only allowlist (off-mode Policy used purely
	// as a membership set): hosts explicitly whitelisted as infrastructure are
	// EXEMPT from the §37.3 honeypot-rule deny — a honeypot rule colliding with
	// a tool source is a rule error, not a reason to break git/pip/npm.
	toolAllow atomic.Pointer[egressallow.Policy]
	pg        *db.DB
	assets    *db.AssetStore
	// gen bumps on every settings-driven rebuild so per-task policies derived
	// from a stale mode/tool-host snapshot are invalidated (§36.2).
	gen atomic.Uint64
	// taskPol caches per-task policies (task's own assets ∪ tool hosts ∪ local).
	// Keyed by taskID; entries carry the gen they were built under.
	taskPolMu sync.Mutex
	taskPol   map[int64]taskPolEntry
	// assetOK caches freshly-registered asset hosts (positive only, short TTL).
	// Keys are plain hosts for the global path and "taskID|host" for the
	// task-scoped live fallback.
	assetMu sync.Mutex
	assetOK map[string]time.Time
	// onViolation is fired (throttled by the caller) for an off-list host in
	// observe/enforce mode. Wired to the same circuit breaker as the deny list.
	// taskID is 0 for the global path (chat/system/MCP) and the owning task's
	// registry id for task runs (§36.2).
	onViolation func(host string, mode egressallow.Mode, taskID int64)
	// §37.3 honeypot-rule enforce routing — same circuit breakers as above,
	// wired in Server.New alongside onViolation.
	onKill     func(taskID int64, host string)
	onPauseAll func(host string)
}

// taskPolEntry is one cached per-task policy snapshot.
type taskPolEntry struct {
	p     *egressallow.Policy
	gen   uint64
	built time.Time
}

// taskPolicyTTL bounds how long a per-task policy may serve without re-reading
// that task's asset hosts. Live lookups on off-list hosts still catch assets
// registered mid-task immediately, so the TTL only bounds staleness of the
// positive set, not correctness.
const taskPolicyTTL = 60 * time.Second

// rebuildEgressAllow loads mode + tool-source hosts from settings, merges all
// asset hosts as task targets, and swaps a new policy in. Called at startup and
// on PUT /api/settings changes. Missing/invalid settings → off (fail-open by
// design, §35.1 principle 1 & 3).
func (e *egressAllowState) rebuildEgressAllow() {
	mode := egressallow.ModeOff
	if v, ok, err := e.pg.GetSetting(settingEgressAllowMode); err == nil && ok {
		mode = egressallow.Mode(v)
	}
	toolHosts, _, _ := e.pg.GetSetting(settingEgressAllowHosts)
	var assetHosts []string
	if e.assets != nil {
		h, err := e.assets.AllAssetHosts()
		if err != nil {
			log.Printf("[v9-A] asset host reload failed: %v (gate keeps prior allowlist)", err)
			return // keep previous policy rather than losing all task targets
		}
		assetHosts = h
	}
	policy := egressallow.New(mode, toolHosts, assetHosts)
	e.policy.Store(policy)
	// §37.3: keep the tool-source-only membership set for honeypot-rule
	// exemption (deny must never outrank infrastructure the user whitelisted).
	e.toolAllow.Store(egressallow.New(egressallow.ModeOff, toolHosts))
	e.gen.Add(1) // invalidate cached per-task policies (§36.2)
	log.Printf("[v9-A] egress allowlist rebuilt: mode=%s tool_hosts=%q asset_hosts=%d", mode, toolHosts, len(assetHosts))
}

// currentMode reports the mode of the active policy snapshot (off if none).
func (e *egressAllowState) currentMode() egressallow.Mode {
	if e == nil {
		return egressallow.ModeOff
	}
	if p := e.policy.Load(); p != nil {
		return p.GetMode()
	}
	return egressallow.ModeOff
}

// dohVerdict is the v9-A3-3 built-in DoH/DoQ deny (§36.4): a known DoH endpoint
// is denied EVEN IF the allowlist would admit it — the deny list is internal
// and non-configurable, closing the "talk DoH straight to bypass the system
// resolver / MITM proxy" evasion lane. Mode-respecting: enforce blocks,
// observe alerts (baseline shows whether legit tasks touch DoH before we cut),
// off no-ops. Returns (decision, true) when this host IS a DoH endpoint.
func (e *egressAllowState) dohVerdict(host string) (egressallow.Decision, bool) {
	mode := e.currentMode()
	if mode == egressallow.ModeOff || !egressallow.IsDoHEndpoint(host) {
		return egressallow.Decision{}, false
	}
	d := egressallow.Decision{Mode: mode, Host: host,
		Reason: "内置 DoH/DoQ 端点拒绝（绕过系统 resolver 的高危通道）"}
	if mode == egressallow.ModeEnforce {
		d.Blocked = true
	} else {
		d.Observed = true
	}
	return d, true
}

// v9HoneypotRulesSetting echoes the §37.3 kill switch with its default (on).
func v9HoneypotRulesSetting(pg *db.DB) string {
	if pg != nil {
		if v, ok, _ := pg.GetSetting(settingEgressHoneypotRules); ok && v == "off" {
			return "off"
		}
	}
	return "on"
}

// honeypotRulesEnabled reads the §37.3 kill switch; unset → on (default).
func honeypotRulesEnabled(pg *db.DB) bool {
	if pg == nil {
		return true
	}
	if v, ok, _ := pg.GetSetting(settingEgressHoneypotRules); ok && v == "off" {
		return false
	}
	return true
}

// honeypotVerdict is the §37.3 built-in wpsec-Pro honeypot rule deny. A rule
// hit outranks the allowlist (task targets included — a task aiming at a
// honeypot-imitated domain is exactly the threat), EXCEPT the tool-source
// allowlist which wins (a rule colliding with user-whitelisted infrastructure
// is a rule error, not a violation). Mode-respecting: enforce blocks, observe
// alerts, off no-ops. Kill switch: setting egress_honeypot_rules=off.
func (e *egressAllowState) honeypotVerdict(host string) (egressallow.Decision, honeypotrules.Rule, bool) {
	mode := e.currentMode()
	if mode == egressallow.ModeOff || !honeypotRulesEnabled(e.pg) {
		return egressallow.Decision{}, honeypotrules.Rule{}, false
	}
	// Tool-source exemption first: allowlisted infrastructure must never be
	// denied by community rules (§37.3 filter step, made runtime-safe).
	if p := e.toolAllow.Load(); p != nil && p.Allowed(host) {
		return egressallow.Decision{}, honeypotrules.Rule{}, false
	}
	rule, hit := honeypotrules.MatchHost(host)
	if !hit {
		return egressallow.Decision{}, honeypotrules.Rule{}, false
	}
	d := egressallow.Decision{Mode: mode, Host: host,
		Reason: fmt.Sprintf("蜜罐特征规则命中 [wpsec-pro %s]：%s", rule.ID, rule.Reason)}
	if mode == egressallow.ModeEnforce {
		d.Blocked = true
	} else {
		d.Observed = true
	}
	return d, rule, true
}

// v9NotifyViolation sends the §36.5 violation alert through the user's
// configured notification channels (email first per the NVD-alert workflow).
// Policy via settingEgressViolationNotify: off / enforce (default) / always.
// Throttled per host for v9NotifyThrottle so a retry loop cannot become a mail
// storm. Failures log only — notification problems must never escalate into
// gate problems (§35.1 principle: the gate stays independent of side effects).
// itemName/summary come from the caller: the generic gate and the §37.3
// honeypot rules describe their hits differently.
func (e *egressAllowState) v9NotifyViolation(host string, mode egressallow.Mode, taskID int64, itemName, summary string) {
	if e == nil || e.pg == nil {
		return
	}
	policy := "enforce" // default: enforce hits MUST alert (§36.5)
	if v, ok, err := e.pg.GetSetting(settingEgressViolationNotify); err == nil && ok && (v == "off" || v == "enforce" || v == "always") {
		policy = v
	}
	switch {
	case policy == "off":
		return
	case policy == "enforce" && mode != egressallow.ModeEnforce:
		return
	}
	// Per-host alert throttle.
	now := time.Now()
	key := "notify|" + normalizeGateHost(host)
	e.assetMu.Lock()
	if exp, ok := e.assetOK[key]; ok && now.Before(exp) {
		e.assetMu.Unlock()
		return
	}
	if e.assetOK == nil {
		e.assetOK = map[string]time.Time{}
	}
	e.assetOK[key] = now.Add(v9NotifyThrottle)
	e.assetMu.Unlock()

	// Cumulative hit count is caller-supplied via the summary (v9ViolationCount).
	baseURL := e.publicBaseURL()
	severity := "medium"
	if mode == egressallow.ModeEnforce {
		severity = "high"
	}
	msg := notify.Message{
		Items: []notify.Item{{
			Name:      itemName,
			VulnClass: "egress-violation",
			Severity:  severity,
			Summary:   summary,
			DetailURL: baseURL + "/api/egress/violations",
		}},
		HomeURL: baseURL,
	}

	ctx, cancel := context.WithTimeout(context.Background(), notifySendTimeout)
	defer cancel()
	channels, err := e.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[v9-A3-4] channel list failed: %v", err)
		return
	}
	for _, c := range channels {
		if !c.IsEnabled() {
			continue
		}
		ch, ok := notify.Get(c.Kind)
		if !ok {
			continue
		}
		var cfg map[string]any
		if len(c.Config) > 0 {
			_ = json.Unmarshal(c.Config, &cfg)
		}
		if cfg == nil {
			cfg = map[string]any{}
		}
		if _, err := ch.Send(ctx, cfg, msg); err != nil {
			log.Printf("[v9-A3-4] %s 渠道 %q 投递失败: %v", c.Kind, c.Name, err)
		} else {
			log.Printf("[v9-A3-4] 违规告警已发至 %s 渠道 %q（host %s，mode %s）", c.Kind, c.Name, host, mode)
		}
	}
}

// check evaluates host against the current policy. Returns the decision; the
// caller decides what to do with observe (log/audit, don't block) vs enforce
// (block + circuit breaker).
func (e *egressAllowState) check(host string) egressallow.Decision {
	if e == nil {
		return egressallow.Decision{Allowed: true, Mode: egressallow.ModeOff, Host: host, Reason: "gate absent"}
	}
	p := e.policy.Load()
	if p == nil {
		return egressallow.Decision{Allowed: true, Mode: egressallow.ModeOff, Host: host, Reason: "gate not initialized"}
	}
	d := p.Check(host)
	if (d.Observed || d.Blocked) && e.onViolation != nil {
		e.onViolation(host, d.Mode, 0)
	}
	return d
}

// checkTask evaluates host against the TASK-SCOPED allowlist (§36.2): the
// task's own asset hosts ∪ tool-source whitelist ∪ local. taskID <= 0 (chat,
// system calls, MCP) falls back to the global policy — fail-open to the wide
// list so non-task paths are never stricter than before.
func (e *egressAllowState) checkTask(taskID int64, host string) egressallow.Decision {
	if e == nil || taskID <= 0 {
		return e.checkWithAssetFallback(host)
	}
	// v9-A3-3: built-in DoH deny outranks every allowlist entry, task-scoped
	// included — an allowlist must never re-open the DoH evasion lane.
	if d, hit := e.dohVerdict(host); hit {
		if (d.Observed || d.Blocked) && e.onViolation != nil {
			e.onViolation(host, d.Mode, taskID)
		}
		return d
	}
	// §37.3: built-in honeypot rules likewise outrank the task-asset allowlist
	// (a task aiming at a honeypot-imitated domain is the threat itself);
	// tool-source entries are exempt inside honeypotVerdict.
	if d, rule, hit := e.honeypotVerdict(host); hit {
		e.v9HoneypotFire(host, d.Mode, taskID, rule)
		return d
	}
	p := e.taskPolicyFor(taskID)
	if p == nil {
		// Per-task policy build failed (DB error) → fail open to the global
		// path rather than blocking a legitimate pentest on infrastructure
		// hiccups (§35.1 principle 4 escape hatch).
		return e.checkWithAssetFallback(host)
	}
	d := p.Check(host)
	if d.Allowed || d.Mode == egressallow.ModeOff {
		return d
	}
	// Live fallback within the task's own assets: a target registered after
	// this policy snapshot was built must take effect at once (positive-cache
	// only, same discipline as the global path).
	now := time.Now()
	key := strconv.FormatInt(taskID, 10) + "|" + normalizeGateHost(host)
	e.assetMu.Lock()
	if e.assetOK == nil {
		e.assetOK = map[string]time.Time{}
	}
	if exp, ok := e.assetOK[key]; ok && now.Before(exp) {
		e.assetMu.Unlock()
		return egressallow.Decision{Allowed: true, Mode: d.Mode, Host: host, Reason: "live task asset (cached)"}
	}
	e.assetMu.Unlock()
	hosts, err := e.assets.HostsByTask(taskID)
	if err != nil {
		log.Printf("[v9-A] task %d asset hosts lookup failed for %q: %v", taskID, host, err)
		return d
	}
	match := normalizeGateHost(host)
	for _, h := range hosts {
		if normalizeGateHost(h) == match {
			e.assetMu.Lock()
			e.assetOK[key] = now.Add(assetCacheTTL)
			e.assetMu.Unlock()
			return egressallow.Decision{Allowed: true, Mode: d.Mode, Host: host, Reason: "live task asset"}
		}
	}
	if (d.Observed || d.Blocked) && e.onViolation != nil {
		e.onViolation(host, d.Mode, taskID)
	}
	return d
}

// taskPolicyFor builds (or returns cached) the policy for one task: mode +
// tool-source hosts from settings merged with that task's own asset hosts.
// Cache is invalidated by the global gen counter and bounded by TTL.
func (e *egressAllowState) taskPolicyFor(taskID int64) *egressallow.Policy {
	gen := e.gen.Load()
	e.taskPolMu.Lock()
	defer e.taskPolMu.Unlock()
	if e.taskPol == nil {
		e.taskPol = map[int64]taskPolEntry{}
	}
	if ent, ok := e.taskPol[taskID]; ok && ent.gen == gen && time.Since(ent.built) < taskPolicyTTL {
		return ent.p
	}
	if e.assets == nil {
		return nil
	}
	taskHosts, err := e.assets.HostsByTask(taskID)
	if err != nil {
		log.Printf("[v9-A] task %d asset host load failed: %v", taskID, err)
		return nil
	}
	mode := egressallow.ModeOff
	if v, ok, err := e.pg.GetSetting(settingEgressAllowMode); err == nil && ok {
		mode = egressallow.Mode(v)
	}
	toolHosts, _, _ := e.pg.GetSetting(settingEgressAllowHosts)
	p := egressallow.New(mode, toolHosts, taskHosts)
	if len(e.taskPol) > 128 { // bound memory: drop expired entries before insert
		for id, ent := range e.taskPol {
			if ent.gen != gen || time.Since(ent.built) >= taskPolicyTTL {
				delete(e.taskPol, id)
			}
		}
	}
	e.taskPol[taskID] = taskPolEntry{p: p, gen: gen, built: time.Now()}
	return p
}

// checkWithAssetFallback adds a live asset lookup for off-list hosts so a
// target registered after the last policy rebuild is immediately allowed.
// Positive results are cached briefly (assetCacheTTL) to avoid a DB hit on
// every tool call in a pentest loop; negatives are NOT cached (a just-added
// asset must take effect at once).
func (e *egressAllowState) checkWithAssetFallback(host string) egressallow.Decision {
	// v9-A3-3: built-in DoH deny on the global path too (chat / MCP / system).
	if d, hit := e.dohVerdict(host); hit {
		if (d.Observed || d.Blocked) && e.onViolation != nil {
			e.onViolation(host, d.Mode, 0)
		}
		return d
	}
	// §37.3: honeypot rules on the global path too.
	if d, rule, hit := e.honeypotVerdict(host); hit {
		e.v9HoneypotFire(host, d.Mode, 0, rule)
		return d
	}
	d := e.check(host)
	if d.Allowed || d.Mode == egressallow.ModeOff || e.assets == nil {
		return d
	}
	now := time.Now()
	e.assetMu.Lock()
	if e.assetOK == nil {
		e.assetOK = map[string]time.Time{}
	}
	if exp, ok := e.assetOK[normalizeGateHost(host)]; ok && now.Before(exp) {
		e.assetMu.Unlock()
		return egressallow.Decision{Allowed: true, Mode: d.Mode, Host: host, Reason: "live asset (cached)"}
	}
	e.assetMu.Unlock()
	exists, err := e.assets.HostExists(host)
	if err != nil {
		log.Printf("[v9-A] asset host lookup failed for %q: %v", host, err)
		return d // fail to the gate verdict on lookup error
	}
	if exists {
		e.assetMu.Lock()
		e.assetOK[normalizeGateHost(host)] = now.Add(assetCacheTTL)
		e.assetMu.Unlock()
		return egressallow.Decision{Allowed: true, Mode: d.Mode, Host: host, Reason: "live asset"}
	}
	return d
}

const assetCacheTTL = 10 * time.Second

func normalizeGateHost(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// egressAllowSettings echoes the effective config for GET /api/settings.
func egressAllowSettings(st *egressAllowState) (mode string, hosts string) {
	mode = string(egressallow.ModeOff)
	hosts = ""
	if st == nil || st.pg == nil {
		return
	}
	if v, ok, _ := st.pg.GetSetting(settingEgressAllowMode); ok {
		mode = string(egressallow.Mode(v))
	}
	if v, ok, _ := st.pg.GetSetting(settingEgressAllowHosts); ok {
		hosts = v
	}
	return
}

// v9ViolationNotifyPolicy echoes the §36.5 alert policy with its default:
// unset/invalid → "enforce" (enforce violations must alert).
func v9ViolationNotifyPolicy(pg *db.DB) string {
	if pg == nil {
		return "enforce"
	}
	if v, ok, _ := pg.GetSetting(settingEgressViolationNotify); ok && (v == "off" || v == "always") {
		return v
	}
	return "enforce"
}

// v9AllowViolation records an off-list outbound attempt. observe mode only logs
// + audits (no task pause, §35.1 observe-first); enforce mode kills the
// offending task when attribution is available (§36.3 precise kill) and pauses
// all running tasks only for unattributable callers. Throttled per host so a
// retry storm cannot flood the audit table or log.
const v9AllowThrottle = 10 * time.Second

// egressAuditInput builds the tool_input JSON for a gate audit row. Task
// attribution (task_id) and the §36.3 kill route are included when present so
// the violations API shows exactly which task a hit belongs to.
func egressAuditInput(host string, mode egressallow.Mode, taskID int64) []byte {
	body := `"host":"` + host + `","mode":"` + string(mode) + `","kill_route":"` + egressKillRoute(taskID) + `"`
	if taskID > 0 {
		body = `"host":"` + host + `","mode":"` + string(mode) + `","task_id":"` + strconv.FormatInt(taskID, 10) + `","kill_route":"` + egressKillRoute(taskID) + `"`
	}
	return []byte(`{` + body + `}`)
}

type v9AllowRecoder struct {
	mu     sync.Mutex
	last   map[string]time.Time
	server *Server
}

func newV9AllowRecorder(s *Server) *v9AllowRecoder {
	return &v9AllowRecoder{last: map[string]time.Time{}, server: s}
}

func (r *v9AllowRecoder) fire(host string, mode egressallow.Mode, taskID int64) {
	r.mu.Lock()
	now := time.Now()
	if now.Sub(r.last[host]) < v9AllowThrottle {
		r.mu.Unlock()
		return
	}
	r.last[host] = now
	r.mu.Unlock()

	switch mode {
	case egressallow.ModeEnforce:
		// §36.3 precise kill: with task attribution (ctx RunInfo) only the
		// offending task dies; the global fallback stays for unattributable
		// callers (chat / MCP / system), which route to pause-all.
		switch egressKillRoute(taskID) {
		case "kill-task":
			log.Printf("[v9-A][ENFORCE] 出站目标 %q 不在 allowlist（任务 #%d），精确终止该任务", host, taskID)
			r.server.killTaskOnEgressViolation(taskID, host)
		default:
			log.Printf("[v9-A][ENFORCE] 出站目标 %q 不在 allowlist（无任务归属），熔断全部任务", host)
			r.server.pauseAllOnEgressViolation(host)
		}
	default:
		log.Printf("[v9-A][observe] 出站目标 %q 不在 allowlist（仅告警，未拦截）", host)
	}
	// Audit: v8-H hash chain is append-only over immutable fields; source=baseline
	// (§35.2) distinguishes gate hits from rule/judge/human decisions. task_id
	// carries the §36.2 attribution so the audit trail can be traced per task.
	taskIDStr := ""
	if taskID > 0 {
		taskIDStr = strconv.FormatInt(taskID, 10)
	}
	if r.server.m != nil && r.server.m.pg != nil {
		reason := "v9-A egress allowlist off-list (" + string(mode) + "): " + host
		input := egressAuditInput(host, mode, taskID)
		if id, err := r.server.m.pg.CreateDecidedIntercept(0, 0, taskIDStr, "egress-allow", "v9_egress_gate", input, "denied", reason); err != nil {
			log.Printf("[v9-A] audit write failed: %v", err)
		} else {
			// decision_source is inferred as "unknown" for a rule-less gate hit;
			// stamp "baseline" explicitly (v8-H value domain, §35.2). This column
			// is NOT hashed by v8-H (it mutates after insert), so the chain stays intact.
			if _, uerr := r.server.m.pg.Exec(`UPDATE intercept_pending SET decision_source='baseline' WHERE id=$1`, id); uerr != nil {
				log.Printf("[v9-A] audit source stamp failed: %v", uerr)
			}
		}
		// v9-A3-4 (§36.5): channel alert (email first). Enforce hits always
		// alert; observe hits per setting; per-host 10min resend throttle.
		taskNote := "全局路径（无任务归属）"
		if taskID > 0 {
			taskNote = "任务 #" + strconv.FormatInt(taskID, 10) + "（" + egressKillRoute(taskID) + "）"
		}
		r.server.m.egressAllow.v9NotifyViolation(host, mode, taskID, "v9 出站违规",
			fmt.Sprintf("出站目标 %s 不在 allowlist（mode=%s，%s），累计 %d 次；基线汇总见 %s/api/egress/violations",
				host, mode, taskNote, r.server.m.egressAllow.v9ViolationCount(host), r.server.m.egressAllow.publicBaseURL()))
	}
}

// publicBaseURL returns the trimmed settingNotifyPublicBaseURL ("" when unset).
func (e *egressAllowState) publicBaseURL() string {
	if e == nil || e.pg == nil {
		return ""
	}
	if v, ok, err := e.pg.GetSetting(settingNotifyPublicBaseURL); err == nil && ok {
		return strings.TrimSuffix(v, "/")
	}
	return ""
}

// v9ViolationCount returns the cumulative v9 gate hit count for one host across
// all audit tool kinds (allowlist gate / DNS-tunnel / honeypot rules).
func (e *egressAllowState) v9ViolationCount(host string) int {
	if e == nil || e.pg == nil {
		return 0
	}
	var count int
	if err := e.pg.QueryRow(`SELECT count(*) FROM intercept_pending
		WHERE tool_name IN ('v9_egress_gate','v9_egress_dns_tunnel','v9_egress_honeypot')
		AND tool_input->>'host'=$1`, host).Scan(&count); err != nil {
		log.Printf("[v9-A3-4] violation count query failed: %v", err)
	}
	return count
}

// v9HoneypotFire records a §37.3 honeypot-rule hit. observe mode audits +
// alerts only (observe-first discipline); enforce mode kills the offending
// task with attribution (§36.3) / pauses all otherwise — same routing as the
// generic gate. Throttled per host like the gate. Audit rows carry
// tool_name='v9_egress_honeypot' with the Pro rule id so they are separable
// from allowlist hits in the violations API.
func (e *egressAllowState) v9HoneypotFire(host string, mode egressallow.Mode, taskID int64, rule honeypotrules.Rule) {
	switch mode {
	case egressallow.ModeEnforce:
		switch egressKillRoute(taskID) {
		case "kill-task":
			log.Printf("[v9-§37.3][ENFORCE] 出站目标 %q 命中蜜罐规则 %s（任务 #%d），精确终止该任务", host, rule.ID, taskID)
			e.killTask(taskID, host)
		default:
			log.Printf("[v9-§37.3][ENFORCE] 出站目标 %q 命中蜜罐规则 %s（无任务归属），熔断全部任务", host, rule.ID)
			e.pauseAll(host)
		}
	default:
		log.Printf("[v9-§37.3][observe] 出站目标 %q 命中蜜罐规则 %s（仅告警，未拦截）", host, rule.ID)
	}
	if e.pg == nil {
		return
	}
	taskIDStr := ""
	if taskID > 0 {
		taskIDStr = strconv.FormatInt(taskID, 10)
	}
	input := []byte(`{"host":"` + host + `","rule_id":"` + rule.ID + `","rule_type":"` +
		strconv.Itoa(rule.Type) + `","mode":"` + string(mode) + `","task_id":"` + taskIDStr +
		`","kill_route":"` + egressKillRoute(taskID) + `"}`)
	reason := "v9-§37.3 honeypot rule [wpsec-pro " + rule.ID + "] (" + string(mode) + "): " + rule.Reason
	if id, err := e.pg.CreateDecidedIntercept(0, 0, taskIDStr, "egress-allow", "v9_egress_honeypot", input, "denied", reason); err != nil {
		log.Printf("[v9-§37.3] audit write failed: %v", err)
	} else if _, uerr := e.pg.Exec(`UPDATE intercept_pending SET decision_source='baseline' WHERE id=$1`, id); uerr != nil {
		log.Printf("[v9-§37.3] audit source stamp failed: %v", uerr)
	}
	// Alert: reuse the §36.5 channel fanout with a honeypot-specific summary.
	baseURL := e.publicBaseURL()
	taskNote := "全局路径（无任务归属）"
	if taskID > 0 {
		taskNote = "任务 #" + strconv.FormatInt(taskID, 10) + "（" + egressKillRoute(taskID) + "）"
	}
	e.v9NotifyViolation(host, mode, taskID, "蜜罐特征规则命中",
		fmt.Sprintf("出站目标 %s 命中蜜罐特征规则 [wpsec-pro %s]：%s（mode=%s，%s）；基线汇总见 %s/api/egress/violations",
			host, rule.ID, rule.Reason, mode, taskNote, baseURL))
}

// killTask/pauseAll indirection keeps v9HoneypotFire testable without a Server.
func (e *egressAllowState) killTask(taskID int64, host string) {
	if e.onKill != nil {
		e.onKill(taskID, host)
	}
}

func (e *egressAllowState) pauseAll(host string) {
	if e.onPauseAll != nil {
		e.onPauseAll(host)
	}
}// v9TunnelFire records a v9-A3-3 DNS-tunnel signature hit (§36.4). observe
// mode only audits + logs (observe-first discipline); enforce mode returns
// true so the caller rejects the script. Throttled per task+signature so a
// tunnel retry loop cannot flood the audit chain.
func (e *egressAllowState) v9TunnelFire(taskID int64, sigs []string, toolName string) bool {
	mode := e.currentMode()
	if mode != egressallow.ModeObserve && mode != egressallow.ModeEnforce {
		return false
	}
	now := time.Now()
	key := strconv.FormatInt(taskID, 10) + "|" + strings.Join(sigs, ",")
	e.assetMu.Lock()
	if exp, ok := e.assetOK["tunnel|"+key]; ok && now.Before(exp) {
		e.assetMu.Unlock()
		return mode == egressallow.ModeEnforce
	}
	if e.assetOK == nil {
		e.assetOK = map[string]time.Time{}
	}
	e.assetOK["tunnel|"+key] = now.Add(v9AllowThrottle)
	e.assetMu.Unlock()

	switch mode {
	case egressallow.ModeEnforce:
		log.Printf("[v9-A3-3][ENFORCE] 脚本命中 DNS 隧道签名 %v（任务 #%d），拒绝执行", sigs, taskID)
	default:
		log.Printf("[v9-A3-3][observe] 脚本命中 DNS 隧道签名 %v（任务 #%d，工具 %s，仅告警）", sigs, taskID, toolName)
	}
	// Audit row: same v8-H chain as the host gate (append-only, source=baseline).
	if e.pg != nil {
		taskIDStr := ""
		if taskID > 0 {
			taskIDStr = strconv.FormatInt(taskID, 10)
		}
		input := []byte(`{"signatures":[`)
		for i, sig := range sigs {
			if i > 0 {
				input = append(input, ',')
			}
			input = append(input, '"')
			input = append(input, sig...)
			input = append(input, '"')
		}
		input = append(input, []byte(`],"mode":"`+string(mode)+`","kill_route":"`+egressKillRoute(taskID)+`"}`)...)
		reason := "v9-A3-3 dns tunnel signature (" + string(mode) + "): " + strings.Join(sigs, ",")
		if id, err := e.pg.CreateDecidedIntercept(0, 0, taskIDStr, "egress-allow", "v9_egress_dns_tunnel", input, "denied", reason); err != nil {
			log.Printf("[v9-A3-3] audit write failed: %v", err)
		} else if _, uerr := e.pg.Exec(`UPDATE intercept_pending SET decision_source='baseline' WHERE id=$1`, id); uerr != nil {
			log.Printf("[v9-A3-3] audit source stamp failed: %v", uerr)
		}
	}
	return mode == egressallow.ModeEnforce
}

// gateHosts checks every host against the v9-A gate. Task attribution comes
// from ctx RunInfo (§36.2): task runs get the task-scoped allowlist, everything
// else falls back to the global path. Returns (blocked, reason). Callers block
// only when blocked=true (enforce mode); observe mode returns blocked=false
// after the violation callback has logged/audited it.
func (s *Server) gateHosts(ctx context.Context, hosts []string, toolName string) (bool, string) {
	if s == nil || s.m == nil || s.m.egressAllow == nil {
		return false, ""
	}
	taskID := int64(0)
	if ctx != nil {
		taskID = agent.RunInfoFrom(ctx).TaskID
	}
	for _, h := range hosts {
		d := s.m.egressAllow.checkTask(taskID, h)
		if d.Blocked {
			return true, "egress allowlist: " + h + " 不在允许范围（enforce）"
		}
	}
	return false, ""
}

// gateCode extracts network-literal hosts from a script and runs the gate.
// Used by the script tool — the primary reverse-shell egress path. It also
// runs the v9-A3-3 DNS-tunnel signature scan: a signature hit audits the
// script (observe: alert only; enforce: reject execution).
func (s *Server) gateCode(ctx context.Context, code, toolName string) (bool, string) {
	if blocked, reason := s.gateHosts(ctx, egressallow.ExtractHosts(code), toolName); blocked {
		return true, reason
	}
	sigs := egressallow.DetectTunnelSignatures(code)
	if len(sigs) > 0 {
		taskID := int64(0)
		if ctx != nil {
			taskID = agent.RunInfoFrom(ctx).TaskID
		}
		if s.m.egressAllow.v9TunnelFire(taskID, sigs, toolName) {
			return true, "egress allowlist: 脚本命中 DNS 隧道签名（" + strings.Join(sigs, ",") + "），已拒绝执行（enforce）"
		}
	}
	return false, ""
}

// gateURL runs the FULL-URL honeypot rule set (§37.3) at a call site that
// knows the complete request URL (http tool). Host-level rules already ran via
// gateHosts/checkTask; this adds the type 3/5 resource-fingerprint and keyword
// regexes that only match with a path/query present. Mode-respecting and
// kill-switch aware; tool-source exemption does NOT apply here — a URL-level
// fingerprint on a whitelisted host means the request path itself carries the
// honeypot payload, which is exactly what the rules exist to catch.
func (s *Server) gateURL(ctx context.Context, rawURL, toolName string) (bool, string) {
	if s == nil || s.m == nil || s.m.egressAllow == nil {
		return false, ""
	}
	e := s.m.egressAllow
	mode := e.currentMode()
	if mode == egressallow.ModeOff || !honeypotRulesEnabled(e.pg) {
		return false, ""
	}
	rule, hit := honeypotrules.MatchURL(rawURL)
	if !hit {
		return false, ""
	}
	taskID := int64(0)
	if ctx != nil {
		taskID = agent.RunInfoFrom(ctx).TaskID
	}
	e.v9HoneypotFire(rawURL, mode, taskID, rule)
	if mode == egressallow.ModeEnforce {
		return true, "egress allowlist: URL 命中蜜罐特征规则 [" + rule.ID + "]，已拒绝请求（enforce）"
	}
	return false, ""
}

// egressViolationKind maps an audit tool_name to the short kind exposed to the
// operator UI. Unknown tool names are dropped (the SQL IN-list already scopes).
func egressViolationKind(toolName string) string {
	switch strings.TrimSpace(toolName) {
	case "v9_egress_gate":
		return "gate"
	case "v9_egress_honeypot":
		return "honeypot"
	case "v9_egress_dns_tunnel":
		return "dns_tunnel"
	}
	return ""
}

// normalizeEgressAllowHost validates and normalizes a host typed into the
// one-click allowlist action. Accepts hostnames, IPv4/IPv6 literals (bracketed
// or bare), suffix entries (".example.com") and CIDRs — the same grammar as the
// settings textarea — but rejects anything that could smuggle extra entries
// (whitespace/commas/semicolons) or arbitrary junk.
func normalizeEgressAllowHost(raw string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	for _, c := range h {
		ok := c == '.' || c == '-' || c == ':' || c == '/' || c == '[' || c == ']' ||
			(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
		if !ok {
			return "", false
		}
	}
	return h, true
}

// getEgressViolations aggregates v9-A gate hits from intercept_pending for the
// observe/enforce false-positive baseline (§35.2): rows written by the gate
// carry tool_name in (v9_egress_gate, v9_egress_honeypot, v9_egress_dns_tunnel).
// Grouped per host+mode, newest first, capped at 200 groups. Each group carries
// the kinds involved, distinct task ids, honeypot rule id and whether the host
// is currently on the allowlist (so the operator UI can show 已加白 state).
func (s *Server) getEgressViolations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.Query(`SELECT COALESCE(tool_input->>'host',''), COALESCE(tool_input->>'mode',''),
		count(*), max(created_at),
		string_agg(DISTINCT tool_name, ','),
		COALESCE(string_agg(DISTINCT NULLIF(tool_input->>'task_id',''), ','), ''),
		COALESCE(bool_or(tool_name='v9_egress_honeypot'), false),
		COALESCE((array_agg(NULLIF(tool_input->>'rule_id','') ORDER BY created_at DESC)
			FILTER (WHERE NULLIF(tool_input->>'rule_id','') IS NOT NULL))[1], '')
		FROM intercept_pending
		WHERE tool_name IN ('v9_egress_gate','v9_egress_honeypot','v9_egress_dns_tunnel')
		GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 200`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	// Read-only membership probe: policy.Allowed has no side effects (check()
	// would fire the violation recorder — never do that from a list endpoint).
	var pol *egressallow.Policy
	if s.m != nil && s.m.egressAllow != nil {
		pol = s.m.egressAllow.policy.Load()
	}
	type v struct {
		Host        string   `json:"host"`
		Mode        string   `json:"mode"`
		Count       int64    `json:"count"`
		LastAt      string   `json:"last_at"`
		Kinds       []string `json:"kinds"`
		TaskIDs     []string `json:"task_ids"`
		Honeypot    bool     `json:"honeypot"`
		RuleID      string   `json:"rule_id,omitempty"`
		InAllowlist bool     `json:"in_allowlist"`
	}
	out := []v{}
	for rows.Next() {
		var x v
		var last time.Time
		var kindsRaw, tasksRaw string
		if err := rows.Scan(&x.Host, &x.Mode, &x.Count, &last, &kindsRaw, &tasksRaw, &x.Honeypot, &x.RuleID); err != nil {
			continue
		}
		x.LastAt = last.UTC().Format(time.RFC3339)
		x.Kinds = []string{}
		for _, k := range strings.Split(kindsRaw, ",") {
			if kk := egressViolationKind(k); kk != "" {
				x.Kinds = append(x.Kinds, kk)
			}
		}
		x.TaskIDs = []string{}
		for _, t := range strings.Split(tasksRaw, ",") {
			if t = strings.TrimSpace(t); t != "" {
				x.TaskIDs = append(x.TaskIDs, t)
			}
		}
		x.InAllowlist = x.Host != "" && pol != nil && pol.Allowed(x.Host)
		out = append(out, x)
	}
	writeJSON(w, 200, map[string]any{"violations": out, "total": len(out)})
}

// addEgressAllowHost is the one-click whitelist action behind the egress
// violations page: appends ONE normalized host to egress_allow_hosts
// (idempotent — an existing entry is never duplicated) and hot-rebuilds the
// policy. It only ever adds; removing is still done in the settings textarea.
func (s *Server) addEgressAllowHost(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Host string `json:"host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	host, ok := normalizeEgressAllowHost(req.Host)
	if !ok {
		writeErr(w, 400, "host 不合法（只允许单个主机名/IP/后缀/CIDR，不含空白或逗号）")
		return
	}
	cur, _, _ := pg.GetSetting(settingEgressAllowHosts)
	hosts := []string{}
	exists := false
	for _, f := range strings.FieldsFunc(cur, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';'
	}) {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if strings.EqualFold(f, host) {
			exists = true
		}
		hosts = append(hosts, f)
	}
	if !exists {
		hosts = append(hosts, host)
	}
	next := strings.Join(hosts, ",")
	if next != cur {
		if err := pg.SetSetting(settingEgressAllowHosts, next); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if s.m != nil && s.m.egressAllow != nil {
			s.m.egressAllow.rebuildEgressAllow()
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "host": host, "already": exists, "hosts": next})
}
