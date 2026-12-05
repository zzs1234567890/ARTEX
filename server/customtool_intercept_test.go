package server

import (
	"context"
	"testing"
)

// TestEnableToolInIntercept pins the §12 wiring: a newly created custom tool
// must land in the intercept-enabled tool set so the rule layer (tool_input
// deny/ask, e.g. the honeypot PS variants) applies to it. Best-effort on
// failure, deduped, persisted across restarts.
func TestEnableToolInIntercept(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := New(context.Background(), m, t.TempDir(), t.TempDir(), t.TempDir())

	// Preserve the shared-DB setting exactly (including its absence) and
	// restore it afterwards — tests may run against the operator's DSN.
	origVal, origOK, _ := m.pg.GetSetting("intercept_enabled_tools")
	restore := func() {
		if origOK {
			_ = m.pg.SetSetting("intercept_enabled_tools", origVal)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`)
		}
		m.interceptor.Invalidate()
	}
	defer restore()
	m.interceptor.Invalidate()

	contains := func(list []string, k string) bool {
		for _, v := range list {
			if v == k {
				return true
			}
		}
		return false
	}

	s.enableToolInIntercept("ct_probe_http")

	tools, err := m.interceptor.GetEnabledTools()
	if err != nil {
		t.Fatalf("GetEnabledTools: %v", err)
	}
	if !contains(tools, "ct_probe_http") {
		t.Fatalf("custom tool missing from enabled set: %v", tools)
	}
	// The set must persist (settings key written), not just cache.
	if m.interceptor.IsToolEnabled("ct_probe_http") != true {
		t.Fatal("IsToolEnabled=false after enable")
	}

	// Idempotent: re-adding must not duplicate.
	s.enableToolInIntercept("ct_probe_http")
	tools2, _ := m.interceptor.GetEnabledTools()
	n := 0
	for _, v := range tools2 {
		if v == "ct_probe_http" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected exactly 1 occurrence, got %d in %v", n, tools2)
	}
}
