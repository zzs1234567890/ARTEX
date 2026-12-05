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
	// Off mode: DoH check no-ops entirely.
	st.policy.Store(egressallow.New(egressallow.ModeOff, "pypi.org"))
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
	st.v9NotifyViolation("c2.attacker.net", egressallow.ModeEnforce, 0)
	st.assetMu.Lock()
	_, armed := st.assetOK["notify|c2.attacker.net"]
	st.assetMu.Unlock()
	if armed {
		t.Fatalf("off policy must not arm the notify throttle")
	}

	// default (unset) = enforce: an enforce hit arms the throttle.
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingEgressViolationNotify)
	st.v9NotifyViolation("c2.attacker.net", egressallow.ModeEnforce, 0)
	st.assetMu.Lock()
	_, armed = st.assetOK["notify|c2.attacker.net"]
	st.assetMu.Unlock()
	if !armed {
		t.Fatalf("default policy (enforce) must arm the notify throttle on an enforce hit")
	}

	// default policy + observe hit: must NOT arm (throttle absent for the
	// fresh host) — observe hits stay silent unless policy=always.
	st.v9NotifyViolation("observe-only.attacker.net", egressallow.ModeObserve, 42)
	st.assetMu.Lock()
	_, armed = st.assetOK["notify|observe-only.attacker.net"]
	st.assetMu.Unlock()
	if armed {
		t.Fatalf("observe hit must not alert under default (enforce) policy")
	}

	// always: observe hit now arms.
	_ = pg.SetSetting(settingEgressViolationNotify, "always")
	st.v9NotifyViolation("observe-only.attacker.net", egressallow.ModeObserve, 42)
	st.assetMu.Lock()
	_, armed = st.assetOK["notify|observe-only.attacker.net"]
	st.assetMu.Unlock()
	if !armed {
		t.Fatalf("always policy must alert on observe hits")
	}
}
