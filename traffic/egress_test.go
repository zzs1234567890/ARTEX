package traffic

import "testing"

func TestEgressDenyMatching(t *testing.T) {
	var e egressDeny

	// Disabled → nothing matches, even with entries loaded.
	e.set(false, "evil.example.com, .telemetry.example, 10.0.0.0/8")
	if e.denied("evil.example.com") {
		t.Error("disabled deny list must match nothing")
	}

	// Enabled: exact host, suffix, and CIDR.
	e.set(true, "evil.example.com, .telemetry.example, 10.0.0.0/8")
	cases := []struct {
		host string
		want bool
	}{{"evil.example.com", true}, {"EVIL.example.COM.", true}, // case + trailing dot
		{"safe.example.com", false},
		{"a.telemetry.example", true},   // suffix entry
		{"telemetry.example", false},    // suffix entry does NOT match apex
		{"10.1.2.3", true},              // CIDR
		{"10.255.255.255", true},        // CIDR edge inside
		{"11.0.0.1", false},             // outside CIDR
		{"10.1.2.3.example.com", false}, // a name, not a literal IP
		{"", false}}
	for _, c := range cases {
		if got := e.denied(c.host); got != c.want {
			t.Errorf("denied(%q) = %v, want %v", c.host, got, c.want)
		}
	}

	// Reload replaces (not merges).
	e.set(true, "only.example.com")
	if e.denied("evil.example.com") || e.denied("a.telemetry.example") {
		t.Error("reload must replace the previous list")
	}
	if !e.denied("only.example.com") {
		t.Error("new entry must match after reload")
	}

	// Garbage entries are skipped, valid ones kept.
	e.set(true, "ok.example.com, not-a-cidr/xx, 192.168.1.0/24, ,  ;  ")
	if !e.denied("ok.example.com") || !e.denied("192.168.1.7") {
		t.Error("valid entries must survive alongside invalid ones")
	}
	if e.denied("not-a-cidr") {
		t.Error("invalid CIDR entry must be dropped")
	}
}

func TestEgressDenyViolationThrottle(t *testing.T) {
	var e egressDeny
	e.set(true, "bad.example.com")

	var calls int
	e.onViolation = func(host string) { calls++ }

	// First violation fires; immediate repeats are throttled.
	e.violation("bad.example.com")
	e.violation("bad.example.com")
	e.violation("bad.example.com")
	if calls != 1 {
		t.Fatalf("expected 1 callback after 3 rapid violations, got %d", calls)
	}

	// A different host gets its own throttle window.
	e.violation("other.example.com")
	if calls != 2 {
		t.Fatalf("expected callback for the second host, got %d calls", calls)
	}

	// No handler installed → must not panic.
	var e2 egressDeny
	e2.set(true, "x.example.com")
	e2.violation("x.example.com")
}
