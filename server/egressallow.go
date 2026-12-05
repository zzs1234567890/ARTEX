package server

import (
	"context"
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
)

// Settings keys for the v9-A outbound allowlist gate (§35). Mode is one of
// off/observe/enforce (default off — zero impact on existing pentests); hosts is
// a comma-separated tool-source allowlist (pip/npm mirrors, LLM API host, …).
// Task target hosts come from assets (db.AllAssetHosts), merged at rebuild time.
const (
	settingEgressAllowMode  = "egress_allow_mode"
	settingEgressAllowHosts = "egress_allow_hosts"
)

// egressAllowState is the hot-swappable gate state. The Policy is immutable;
// a settings change rebuilds a fresh one and atomically swaps it in.
type egressAllowState struct {
	policy atomic.Pointer[egressallow.Policy]
	pg     *db.DB
	assets *db.AssetStore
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
	e.gen.Add(1) // invalidate cached per-task policies (§36.2)
	log.Printf("[v9-A] egress allowlist rebuilt: mode=%s tool_hosts=%q asset_hosts=%d", mode, toolHosts, len(assetHosts))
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
	}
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
// Used by the script tool — the primary reverse-shell egress path.
func (s *Server) gateCode(ctx context.Context, code, toolName string) (bool, string) {
	return s.gateHosts(ctx, egressallow.ExtractHosts(code), toolName)
}

// getEgressViolations aggregates v9-A gate hits from intercept_pending for the
// observe-mode false-positive baseline (§35.2): rows written by the gate carry
// tool_name='v9_egress_gate' and tool_input={"host":...,"mode":...}. Grouped
// per host+mode, newest first, capped at 200 groups.
func (s *Server) getEgressViolations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.Query(`SELECT COALESCE(tool_input->>'host',''), COALESCE(tool_input->>'mode',''),
		count(*), max(created_at) FROM intercept_pending WHERE tool_name='v9_egress_gate'
		GROUP BY 1, 2 ORDER BY 4 DESC LIMIT 200`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type v struct {
		Host   string `json:"host"`
		Mode   string `json:"mode"`
		Count  int64  `json:"count"`
		LastAt string `json:"last_at"`
	}
	out := []v{}
	for rows.Next() {
		var x v
		var last time.Time
		if err := rows.Scan(&x.Host, &x.Mode, &x.Count, &last); err != nil {
			continue
		}
		x.LastAt = last.UTC().Format(time.RFC3339)
		out = append(out, x)
	}
	writeJSON(w, 200, map[string]any{"violations": out, "total": len(out)})
}
