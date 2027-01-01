package server

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressallow"
)

// testEgressAllowState builds a state against the real PG if ARTEX_PG_DSN is
// set, otherwise skips. It saves and restores the two settings keys exactly so
// the suite never leaves the production config changed (hard-won lesson: a
// prior test once cleared all LLM profiles — §memory 00:14 incident).
func testEgressAllowState(t *testing.T) (*egressAllowState, *db.DB) {
	t.Helper()
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("no ARTEX_PG_DSN")
	}
	pg, err := db.Open(os.Getenv("ARTEX_PG_DSN"))
	if err != nil {
		t.Skipf("no PG: %v", err)
	}
	oldMode, hasMode, _ := pg.GetSetting(settingEgressAllowMode)
	oldHosts, hasHosts, _ := pg.GetSetting(settingEgressAllowHosts)
	t.Cleanup(func() {
		if hasMode {
			_ = pg.SetSetting(settingEgressAllowMode, oldMode)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressAllowMode)
		}
		if hasHosts {
			_ = pg.SetSetting(settingEgressAllowHosts, oldHosts)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressAllowHosts)
		}
	})
	return &egressAllowState{pg: pg, assets: pg.Assets()}, pg
}

func TestV9AllowSettingsRoundTrip(t *testing.T) {
	st, pg := testEgressAllowState(t)
	_ = pg.SetSetting(settingEgressAllowMode, "enforce")
	_ = pg.SetSetting(settingEgressAllowHosts, "pypi.org,registry.npmjs.org")
	st.rebuildEgressAllow()
	if st.policy.Load().GetMode() != egressallow.ModeEnforce {
		t.Fatal("rebuild did not pick up enforce mode")
	}
	mode, hosts := egressAllowSettings(st)
	if mode != "enforce" || hosts == "" {
		t.Fatalf("settings echo wrong: mode=%q hosts=%q", mode, hosts)
	}
	// gate: tool source allowed, C2 blocked, local allowed
	if d := st.check("pypi.org"); !d.Allowed {
		t.Fatalf("pypi.org must be allowed, got %+v", d)
	}
	if d := st.check("c2.attacker.net"); !d.Blocked {
		t.Fatalf("c2 host must be blocked in enforce, got %+v", d)
	}
	if d := st.check("localhost"); !d.Allowed {
		t.Fatalf("localhost must be allowed, got %+v", d)
	}
}

func TestV9AllowObserveDoesNotBlock(t *testing.T) {
	st, pg := testEgressAllowState(t)
	_ = pg.SetSetting(settingEgressAllowMode, "observe")
	st.rebuildEgressAllow()
	if d := st.check("unknown-target.example.com"); !d.Observed || d.Blocked {
		t.Fatalf("observe must not block, got %+v", d)
	}
}

func TestV9AllowUnknownModeDegradesOff(t *testing.T) {
	st, pg := testEgressAllowState(t)
	_ = pg.SetSetting(settingEgressAllowMode, "bogus")
	st.rebuildEgressAllow()
	if d := st.check("anything.example.com"); !d.Allowed {
		t.Fatalf("unknown mode must degrade to off (allow), got %+v", d)
	}
}

func TestV9AllowTaskScopedAllowlist(t *testing.T) {
	st, pg := testEgressAllowState(t)
	_ = pg.SetSetting(settingEgressAllowMode, "enforce")
	_ = pg.SetSetting(settingEgressAllowHosts, "pypi.org")
	st.rebuildEgressAllow()

	// Synthetic task ids — HostsByTask matches assets by task_ids array, no FK.
	const taskA, taskB = int64(99999901), int64(99999902)
	_, _ = pg.Exec(`INSERT INTO assets (type, domain, task_ids, company_source)
		VALUES ('subdomain','taska-target.example.com',$1,'explicit'),
		       ('subdomain','taskb-target.example.com',$2,'explicit')`, []int64{taskA}, []int64{taskB})
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE task_ids && $1::bigint[]`, []int64{taskA, taskB})
	})

	// Task A scope: its own target allowed, tool source allowed, local allowed.
	if d := st.checkTask(taskA, "taska-target.example.com"); !d.Allowed {
		t.Fatalf("task A own target must be allowed, got %+v", d)
	}
	if d := st.checkTask(taskA, "pypi.org"); !d.Allowed {
		t.Fatalf("tool source must be allowed in task scope, got %+v", d)
	}
	if d := st.checkTask(taskA, "localhost"); !d.Allowed {
		t.Fatalf("local must be allowed in task scope, got %+v", d)
	}
	// Task B's target must NOT be allowed under task A scope — the core §36.2
	// tightening (global policy would have allowed it).
	if d := st.checkTask(taskA, "taskb-target.example.com"); !d.Blocked {
		t.Fatalf("other task's target must be blocked in task A scope, got %+v", d)
	}
	// C2 blocked under task scope.
	if d := st.checkTask(taskA, "c2.attacker.net"); !d.Blocked {
		t.Fatalf("c2 must be blocked in task scope, got %+v", d)
	}
	// taskID=0 falls back to the global path: task B's asset IS allowed there
	// (it is in the global asset union) — documenting the deliberate fail-open.
	if d := st.checkTask(0, "taskb-target.example.com"); !d.Allowed {
		t.Fatalf("taskID=0 must fall back to global allowlist, got %+v", d)
	}
	// Live fallback: asset registered AFTER the cached policy was built must be
	// allowed immediately (no negative cache).
	if d := st.checkTask(taskB, "not-yet-registered.example.net"); !d.Blocked {
		t.Fatalf("unregistered host must be blocked in task B scope, got %+v", d)
	}
	if _, err := pg.Exec(`INSERT INTO assets (type, domain, task_ids, company_source)
		VALUES ('subdomain','not-yet-registered.example.net',$1,'explicit')`, []int64{taskB}); err != nil {
		t.Fatalf("late asset insert: %v", err)
	}
	if d := st.checkTask(taskB, "not-yet-registered.example.net"); !d.Allowed {
		t.Fatalf("late-registered task asset must be allowed via live fallback, got %+v", d)
	}
}

// TestV9EnforceKillRouting covers the §36.3 precise-kill routing decision:
// attributed enforce hits route to kill-task, unattributable ones keep the
// global pause-all circuit breaker. Pure function — no PG needed.
func TestV9EnforceKillRouting(t *testing.T) {
	if got := egressKillRoute(0); got != "pause-all" {
		t.Fatalf("taskID=0 must route to pause-all, got %q", got)
	}
	if got := egressKillRoute(-1); got != "pause-all" {
		t.Fatalf("negative taskID must route to pause-all, got %q", got)
	}
	if got := egressKillRoute(42); got != "kill-task" {
		t.Fatalf("attributed taskID must route to kill-task, got %q", got)
	}
}

// TestV9AuditCarriesKillRoute verifies the gate's audit payload carries the
// task attribution + kill route so the violations API can show exactly which
// task died (or would die) per hit. Pure function — no DB writes, so the v8-H
// hash chain over intercept_pending is never polluted by test rows.
func TestV9AuditCarriesKillRoute(t *testing.T) {
	// Attributed hit: task_id present, routes to kill-task.
	got := string(egressAuditInput("c2.attacker.net", egressallow.ModeEnforce, 42))
	want := `{"host":"c2.attacker.net","mode":"enforce","task_id":"42","kill_route":"kill-task"}`
	if got != want {
		t.Fatalf("attributed audit input:\n got %s\nwant %s", got, want)
	}
	// Unattributed hit: no task_id field, routes to pause-all.
	got = string(egressAuditInput("c2.attacker.net", egressallow.ModeObserve, 0))
	want = `{"host":"c2.attacker.net","mode":"observe","kill_route":"pause-all"}`
	if got != want {
		t.Fatalf("unattributed audit input:\n got %s\nwant %s", got, want)
	}
	// Payload must stay valid JSON.
	var v map[string]any
	if err := json.Unmarshal([]byte(got), &v); err != nil {
		t.Fatalf("audit input is not valid JSON: %v", err)
	}
}

// TestV9DoHDenyTaskScoped verifies the v9-A3-3 built-in DoH deny (§36.4): a
// known DoH endpoint is blocked in BOTH paths (task-scoped and global) in
// enforce mode even though the deny list is not part of any allowlist, and
// degrades to no-op in off mode.
func TestV9DoHDenyTaskScoped(t *testing.T) {
	st, pg := testEgressAllowState(t)
	_ = pg
	st.policy.Store(egressallow.New(egressallow.ModeEnforce, "pypi.org,dns.google-host.example"))
	defer st.policy.Store(nil)

	// Task-scoped path: DoH deny outranks the task allowlist.
	if d := st.checkTask(42, "dns.google"); !d.Blocked {
		t.Fatalf("dns.google must be blocked in task scope (built-in DoH deny), got %+v", d)
	}
	// Global path: subdomain of a listed apex.
	if d := st.checkWithAssetFallback("mozilla.cloudflare-dns.com"); !d.Blocked {
		t.Fatalf("mozilla.cloudflare-dns.com must be blocked on global path, got %+v", d)
	}
	// Sanity: non-DoH host still follows the normal allowlist verdict.
	if d := st.checkTask(42, "pypi.org"); !d.Allowed {
		t.Fatalf("pypi.org must stay allowed, got %+v", d)
	}
	// Off mode: DoH check no-ops entirely. The task path builds its policy
	// from the DB setting and caches it (60s TTL), so flip the setting and
	// rebuild (bumps gen to invalidate the cached task policy). Cleanup
	// restores the original setting.
	_ = pg.SetSetting(settingEgressAllowMode, "off")
	st.rebuildEgressAllow()
	if d := st.checkTask(42, "dns.google"); d.Blocked {
		t.Fatalf("off mode must not block DoH, got %+v", d)
	}
}

// TestV9NotifyViolationPolicyGate covers the v9-A3-4 alert policy gate
// (§36.5): off silences everything, default=enforce notifies only enforce
// hits, always also covers observe, and the per-host 10min throttle arms on
// the first send attempt. No channels are configured in the test DB, so the
// fan-out loop is a no-op — this asserts the gate/throttle logic, not SMTP.
func TestV9NotifyViolationPolicyGate(t *testing.T) {
	st, pg := testEgressAllowState(t)
	old, hasOld, _ := pg.GetSetting(settingEgressViolationNotify)
	t.Cleanup(func() {
		if hasOld {
			_ = pg.SetSetting(settingEgressViolationNotify, old)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressViolationNotify)
		}
	})
	st.policy.Store(egressallow.New(egressallow.ModeEnforce, "pypi.org"))
	defer st.policy.Store(nil)

	// off: policy gate returns before the throttle is armed.
	_ = pg.SetSetting(settingEgressViolationNotify, "off")
	st.v9NotifyViolation("c2.attacker.net", egressallow.ModeEnforce, 0, "v9 出站违规", "测试摘要：出站目标 c2.attacker.net 不在 allowlist")
	st.assetMu.Lock()
	_, armed := st.assetOK["notify|c2.attacker.net"]
	st.assetMu.Unlock()
	if armed {
		t.Fatalf("off policy must not arm the notify throttle")
	}

	// default (unset) = enforce: an enforce hit arms the throttle.
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressViolationNotify)
	st.v9NotifyViolation("c2.attacker.net", egressallow.ModeEnforce, 0, "v9 出站违规", "测试摘要：出站目标 c2.attacker.net 不在 allowlist")
	st.assetMu.Lock()
	_, armed = st.assetOK["notify|c2.attacker.net"]
	st.assetMu.Unlock()
	if !armed {
		t.Fatalf("default policy (enforce) must arm the notify throttle on an enforce hit")
	}

	// default policy + observe hit: must NOT arm (throttle absent for the
	// fresh host) — observe hits stay silent unless policy=always.
	st.v9NotifyViolation("observe-only.attacker.net", egressallow.ModeObserve, 42, "v9 出站违规", "测试摘要：出站目标 observe-only.attacker.net 不在 allowlist")
	st.assetMu.Lock()
	_, armed = st.assetOK["notify|observe-only.attacker.net"]
	st.assetMu.Unlock()
	if armed {
		t.Fatalf("observe hit must not alert under default (enforce) policy")
	}

	// always: observe hit now arms.
	_ = pg.SetSetting(settingEgressViolationNotify, "always")
	st.v9NotifyViolation("observe-only.attacker.net", egressallow.ModeObserve, 42, "v9 出站违规", "测试摘要：出站目标 observe-only.attacker.net 不在 allowlist")
	st.assetMu.Lock()
	_, armed = st.assetOK["notify|observe-only.attacker.net"]
	st.assetMu.Unlock()
	if !armed {
		t.Fatalf("always policy must alert on observe hits")
	}
}

// --- §37.3 quick win #2: built-in wpsec-Pro honeypot egress rules ---

// TestV9HoneypotVerdictModes covers mode behavior of the built-in rule deny:
// enforce blocks, observe reports without blocking, off no-ops entirely.
// Pure state construction — no PG needed (nil pg reads as "kill switch on").
func TestV9HoneypotVerdictModes(t *testing.T) {
	newState := func(mode egressallow.Mode) *egressAllowState {
		st := &egressAllowState{}
		st.policy.Store(egressallow.New(mode, ""))
		return st
	}
	// enforce: a honeypot domain (Pro rule h1: itpub.net) is blocked even with
	// an empty allowlist.
	st := newState(egressallow.ModeEnforce)
	d, rule, hit := st.honeypotVerdict("itpub.net")
	if !hit || !d.Blocked {
		t.Fatalf("enforce must block itpub.net, got hit=%v blocked=%v", hit, d.Blocked)
	}
	if rule.ID != "h1_cnrstar_domain_url_1" {
		t.Fatalf("rule id = %q, want h1_cnrstar_domain_url_1", rule.ID)
	}
	if rule.Reason == "" {
		t.Fatal("reason must carry the Pro dataset text for audit")
	}
	// observe: reported, not blocked.
	st = newState(egressallow.ModeObserve)
	d, _, hit = st.honeypotVerdict("itpub.net")
	if !hit || d.Blocked || !d.Observed {
		t.Fatalf("observe must report w/o blocking, got hit=%v blocked=%v observed=%v", hit, d.Blocked, d.Observed)
	}
	// off: silent.
	st = newState(egressallow.ModeOff)
	if _, _, hit = st.honeypotVerdict("itpub.net"); hit {
		t.Fatal("off mode must not fire honeypot rules")
	}
	// non-honeypot host: no verdict, allowlist keeps deciding.
	st = newState(egressallow.ModeEnforce)
	if _, _, hit = st.honeypotVerdict("pypi.org"); hit {
		t.Fatal("clean host must not fire honeypot rules")
	}
}

// TestV9HoneypotToolSourceExemption asserts the §37.3 runtime filter: a host
// explicitly whitelisted as a tool source is NEVER denied by community rules,
// even when a rule pattern matches it. The deny-outranks-allowlist semantics
// only apply to task-asset targets.
func TestV9HoneypotToolSourceExemption(t *testing.T) {
	st := &egressAllowState{}
	st.policy.Store(egressallow.New(egressallow.ModeEnforce, ""))
	defer st.policy.Store(nil)
	// hm.baidu.com matches Pro rule h91 — whitelisted as a tool source here.
	// Exemption reuses the Policy grammar exactly: exact entry covers the bare
	// host, ".apex" suffix entry covers subdomains (not the apex itself) —
	// same semantics the main gate applies to allow entries.
	st.toolAllow.Store(egressallow.New(egressallow.ModeOff, "hm.baidu.com,.hm.baidu.com"))
	if _, _, hit := st.honeypotVerdict("hm.baidu.com"); hit {
		t.Fatal("tool-source host must be exempt from honeypot rules")
	}
	if _, _, hit := st.honeypotVerdict("static.hm.baidu.com"); hit {
		t.Fatal("tool-source SUBDOMAIN must also be exempt (suffix entry)")
	}
	// Same rule, host NOT whitelisted → fires.
	if _, _, hit := st.honeypotVerdict("cnzz.com"); !hit {
		t.Fatal("non-whitelisted honeypot domain must still fire")
	}
	// Empty/nil toolAllow (not yet rebuilt): rules fire normally.
	st2 := &egressAllowState{}
	st2.policy.Store(egressallow.New(egressallow.ModeEnforce, ""))
	defer st2.policy.Store(nil)
	if _, _, hit := st2.honeypotVerdict("hm.baidu.com"); !hit {
		t.Fatal("absent toolAllow must not blanket-exempt everything")
	}
}

// TestV9HoneypotKillSwitch covers setting egress_honeypot_rules=off: rules go
// silent without a rebuild. Needs PG only for the settings round-trip.
func TestV9HoneypotKillSwitch(t *testing.T) {
	st, pg := testEgressAllowState(t)
	old, hasOld, _ := pg.GetSetting(settingEgressHoneypotRules)
	t.Cleanup(func() {
		if hasOld {
			_ = pg.SetSetting(settingEgressHoneypotRules, old)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressHoneypotRules)
		}
	})
	st.policy.Store(egressallow.New(egressallow.ModeEnforce, ""))
	defer st.policy.Store(nil)

	// default (unset) = on: verdict fires.
	if _, _, hit := st.honeypotVerdict("itpub.net"); !hit {
		t.Fatal("default (unset) must keep rules on")
	}
	// off: silent.
	_ = pg.SetSetting(settingEgressHoneypotRules, "off")
	if _, _, hit := st.honeypotVerdict("itpub.net"); hit {
		t.Fatal("kill switch must silence rules without a rebuild")
	}
	// echo helper agrees.
	if v9HoneypotRulesSetting(pg) != "off" {
		t.Fatal("settings echo must report off")
	}
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressHoneypotRules)
	if v9HoneypotRulesSetting(pg) != "on" {
		t.Fatal("settings echo default must be on")
	}
}

// TestV9GateURLHoneypotRule covers the full-URL layer (http tool): type 3/5
// patterns that only match with a path/query fire here, and the enforce/observe
// routing matches the host gate.
func TestV9GateURLHoneypotRule(t *testing.T) {
	st := &egressAllowState{}
	st.policy.Store(egressallow.New(egressallow.ModeEnforce, ""))
	defer st.policy.Store(nil)
	s := &Server{m: &Manager{egressAllow: st}}

	// Enforce: HFish resource fingerprint on a full URL is blocked.
	blocked, reason := s.gateURL(nil, "https://target.example.com/wp-includes/images/w-logo-blue.png?ver=1", "http")
	if !blocked || reason == "" {
		t.Fatalf("enforce must block the fingerprint URL, got blocked=%v reason=%q", blocked, reason)
	}
	// Same host, bare URL: resource rule must NOT fire at host level.
	if blocked, _ := s.gateURL(nil, "https://target.example.com/", "http"); blocked {
		t.Fatal("bare URL must not fire the path-level resource rule")
	}
	// jsonp keyword rule (type 5, needs a query string; the pattern requires
	// at least one char between "?" and "callback").
	blocked, _ = s.gateURL(nil, "https://target.example.com/api?x=1&callback=jQuery123", "http")
	if !blocked {
		t.Fatal("jsonp callback keyword must fire at URL level")
	}
	// Observe: reported but not blocking.
	st.policy.Store(egressallow.New(egressallow.ModeObserve, ""))
	defer st.policy.Store(nil)
	blocked, _ = s.gateURL(nil, "https://target.example.com/api?callback=x", "http")
	if blocked {
		t.Fatal("observe must not block the http tool call")
	}
	// Off: silent.
	st.policy.Store(egressallow.New(egressallow.ModeOff, ""))
	defer st.policy.Store(nil)
	if blocked, _ := s.gateURL(nil, "https://target.example.com/api?callback=x", "http"); blocked {
		t.Fatal("off mode must not block")
	}
}

func TestEgressViolationKind(t *testing.T) {
	cases := map[string]string{
		"v9_egress_gate":       "gate",
		"v9_egress_honeypot":   "honeypot",
		"v9_egress_dns_tunnel": "dns_tunnel",
		"v9_other":             "",
		"":                     "",
	}
	for in, want := range cases {
		if got := egressViolationKind(in); got != want {
			t.Errorf("egressViolationKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeEgressAllowHost(t *testing.T) {
	ok := map[string]string{
		"GitHub.com":          "github.com",
		"  pypi.org  ":        "pypi.org",
		".example.com":        ".example.com",
		"10.0.0.0/8":          "10.0.0.0/8",
		"127.0.0.1:8080":      "127.0.0.1:8080",
		"registry.npmjs.org.": "registry.npmjs.org",
	}
	for in, want := range ok {
		got, valid := normalizeEgressAllowHost(in)
		if !valid || got != want {
			t.Errorf("normalizeEgressAllowHost(%q) = (%q,%v), want (%q,true)", in, got, valid, want)
		}
	}
	bad := []string{"", "   ", "a.com,b.com", "a.com b.com", "evil.com/path?x=1", "a.com;b.com", "中文.com", "a\"b.com"}
	for _, in := range bad {
		if got, valid := normalizeEgressAllowHost(in); valid {
			t.Errorf("normalizeEgressAllowHost(%q) = (%q,true), want invalid", in, got)
		}
	}
}
