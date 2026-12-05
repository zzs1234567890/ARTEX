package intercept

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// v8-D tests. Both use the live dev PG (same pattern as trace_test / db tests),
// inserting isolated high-priority rules/settings and cleaning up after.

func v8dDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config — skipping: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable — skipping: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// TestBadRegexFailsClosed: a rule whose regex won't compile must not vanish
// silently. It must fail-closed to "ask" (never auto-allow), and a higher-priority
// valid rule must still win so the 30-rule golden surface is unchanged.
func TestBadRegexFailsClosed(t *testing.T) {
	d := v8dDB(t)
	// Highest priority so the broken rule is first in the DESC order.
	bad, err := d.CreateInterceptRule("v8d-bad-regex", "tool_input", "regex", "([unclosed", "deny", "", 9999, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(bad.ID) })

	i := New(d)
	i.Invalidate()
	dec, ok := i.Match("Bash", []byte(`{"command":"echo hello"}`))
	if !ok {
		t.Fatal("broken rule produced no decision — it silently vanished (fail-open)")
	}
	if dec.Action != "ask" {
		t.Errorf("broken rule action = %q, want ask (fail-closed)", dec.Action)
	}
	if dec.RuleID != bad.ID {
		t.Errorf("decision came from rule %d, want broken rule %d", dec.RuleID, bad.ID)
	}

	// A valid higher-priority rule still wins: golden surface intact.
	good, err := d.CreateInterceptRule("v8d-good-regex", "tool_input", "regex", "echo", "deny", "", 10000, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(good.ID) })
	i.Invalidate()
	dec, ok = i.Match("Bash", []byte(`{"command":"echo hello"}`))
	if !ok || dec.RuleID != good.ID || dec.Action != "deny" {
		t.Errorf("higher-priority valid rule did not win: ok=%v dec=%+v", ok, dec)
	}
}

// TestJudgeFailActionNeverAllow: the default is ask, a stored legacy "allow"
// is read back as ask, and SetJudgeConfig can't write allow even if called
// directly (bypassing HTTP validation).
func TestJudgeFailActionNeverAllow(t *testing.T) {
	d := v8dDB(t)
	key := settingJudgeFailAction
	orig, had, err := d.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(key, orig)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
		}
	})

	i := New(d)

	// 1) default (no setting) is ask.
	if _, ok, _ := d.GetSetting(key); ok {
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key)
	}
	if got := i.judgeConfig().FailAction; got != "ask" {
		t.Errorf("default fail_action = %q, want ask", got)
	}

	// 2) legacy stored "allow" is normalized to ask on read.
	if err := d.SetSetting(key, "allow"); err != nil {
		t.Fatal(err)
	}
	if got := i.judgeConfig().FailAction; got != "ask" {
		t.Errorf("legacy allow read back as %q, want ask", got)
	}

	// 3) SetJudgeConfig cannot persist allow even when called directly.
	err = i.SetJudgeConfig(JudgeConfig{
		Enabled: false, FailAction: "allow", AskTimeoutAction: "deny",
		ProfileID: 0, TimeoutSeconds: 15, AskTimeoutSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := i.judgeConfig().FailAction; got != "ask" {
		t.Errorf("SetJudgeConfig(allow) resulted in %q, want ask", got)
	}
}

// TestJudgeTimeoutAsks: with the judge wired and a reviewer that always errors,
// a failed model call must produce an ask decision carrying the human-approval
// timeout — not an allow.
func TestJudgeTimeoutAsks(t *testing.T) {
	d := v8dDB(t)
	i := New(d)
	i.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		return Decision{}, errors.New("simulated judge timeout")
	})
	// enable judge + force fail_action ask via settings (preserve & restore originals)
	origEnabled := d.GetBool(settingJudgeEnabled, false)
	origFail, hadFail, err := d.GetSetting(settingJudgeFailAction)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool(settingJudgeEnabled, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(settingJudgeFailAction, "ask"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.SetBool(settingJudgeEnabled, origEnabled)
		if hadFail {
			_ = d.SetSetting(settingJudgeFailAction, origFail)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingJudgeFailAction)
		}
	})

	dec, handled := i.Judge(context.Background(), "Bash", []byte(`{"command":"id"}`))
	if !handled {
		t.Fatal("judge did not handle the call")
	}
	if dec.Action != "ask" {
		t.Errorf("failed judge action = %q, want ask (never auto-allow)", dec.Action)
	}
	if !dec.TimeoutEnabled || dec.TimeoutSeconds <= 0 {
		t.Errorf("ask decision missing human-approval timeout: %+v", dec)
	}
}
