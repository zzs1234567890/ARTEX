package traffic

import (
	"testing"
	"time"
)

// TestEgressContentScan covers the v6 §29.2 outbound content scanner: key-shape
// strings in query/body are caught, inbound-style values and clean payloads are
// not; header data is out of scope by design (VDP: replaying the target's own
// leaked key in Authorization is legitimate).
func TestEgressContentScan(t *testing.T) {
	var e egressContent
	e.set(true)
	e.set(true) // idempotent

	cases := []struct {
		name  string
		query string
		body  string
		want  string
	}{
		{"sk-key-in-body", "", `{"data":"token=sk-AbCdEfGh1234567890abcdEFgh"}`, "secret-shape"},
		{"dsn-in-query", "callback=postgres://u:secret@10.0.0.1/db", "", "secret-shape"},
		{"jwt-key-name", "", "cat output of jwt.key uploaded", "secret-shape"},
		{"private-key", "", "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", "private-key"},
		{"clean-post", "", `{"q":"admin login page","depth":2}`, ""},
		{"sk-shape-only-in-header", "", "", ""}, // header input is never passed in
		{"empty", "", "", ""},
	}
	for _, tc := range cases {
		if got := e.scan(tc.query, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: rule=%q want %q", tc.name, got, tc.want)
		}
	}

	// disarmed → never matches
	var off egressContent
	off.set(false)
	if got := off.scan("", []byte("sk-AbCdEfGh1234567890abcdEFgh")); got != "" {
		t.Errorf("disarmed scanner must not match, got %q", got)
	}
}

// TestTarpitTracker covers the v6 §29.3 per-host quota: under limit passes, over
// limit blocks, idle-window reset clears the counter, onTrip fires (throttled).
func TestTarpitTracker(t *testing.T) {
	var tp tarpitTracker
	trips := 0
	tp.onTrip = func(host string) { trips++ }
	tp.set(true, 3)

	// limit 3 → first three requests pass, fourth blocks
	for i := 0; i < 3; i++ {
		if tp.hit("maze.example.com") {
			t.Fatalf("req %d must pass under quota", i+1)
		}
	}
	if !tp.hit("maze.example.com") {
		t.Fatal("request past the quota must be blocked")
	}
	if trips != 1 {
		t.Fatalf("onTrip must fire once on first trip, got %d", trips)
	}
	// further hits stay blocked but do not re-fire onTrip (throttled)
	for i := 0; i < 5; i++ {
		if !tp.hit("maze.example.com") {
			t.Fatal("post-quota requests must stay blocked")
		}
	}
	if trips != 1 {
		t.Fatalf("onTrip must stay throttled, got %d", trips)
	}

	// other host unaffected
	if tp.hit("normal.example.com") {
		t.Fatal("quota is per-host")
	}

	// idle window reset
	tp.mu.Lock()
	tp.lastSeen["maze.example.com"] = time.Now().Add(-2 * tarpitWindow)
	tp.mu.Unlock()
	if tp.hit("maze.example.com") {
		t.Fatal("counter must reset after the idle window")
	}

	// disabled → never blocks
	var off tarpitTracker
	off.set(false, 1)
	for i := 0; i < 5; i++ {
		if off.hit("maze.example.com") {
			t.Fatal("disabled tracker must not block")
		}
	}

	// limit<=0 falls back to the 300 default
	var d tarpitTracker
	d.set(true, 0)
	d.mu.Lock()
	def := d.limit
	d.mu.Unlock()
	if def != 300 {
		t.Fatalf("limit<=0 must fall back to 300, got %d", def)
	}
}
