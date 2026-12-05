package server

import (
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
