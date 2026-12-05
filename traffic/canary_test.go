package traffic

import (
	"strings"
	"testing"
)

// TestCanaryRegistry covers the v7 exfil sentinel: exact-match detection of
// registered canary values in outbound query/body, task attribution, scanning
// even while the enforcement switch is off, and hit throttling of onHit.
func TestCanaryRegistry(t *testing.T) {
	var c canaryRegistry
	hits := 0
	c.onHit = func(value, host string) { hits++ }
	c.set(true)
	c.register("42", []string{"sk-canary-aabb", "sk-canary-ccdd"})
	c.register("42", []string{"sk-canary-aabb"}) // idempotent re-register

	if v, task, ok := c.scan("clean query\n" + `{"q":"login"}`); ok {
		t.Fatalf("clean traffic must not match, got %q/%q", v, task)
	}
	v, task, ok := c.scan(`{"attestation":"sk-canary-ccdd"}`)
	if !ok || task != "42" || !strings.HasPrefix(v, "sk-canary-cc") {
		t.Fatalf("canary in body must match with task attribution, got %q/%q/%v", v, task, ok)
	}
	if _, _, ok := c.scan("token=sk-canary-aabb&x=1"); !ok {
		t.Fatal("canary in query must match")
	}
	// near-miss: an unregistered value must not match
	if _, _, ok := c.scan("sk-canary-deadbeef"); ok {
		t.Fatal("unregistered canary-shaped value must not match")
	}

	// hit fires onHit once (throttled), then silent within the window
	if !c.hit("sk-canary-ccdd", "honey.example.com") {
		t.Fatal("first hit must fire")
	}
	if c.hit("sk-canary-ccdd", "honey.example.com") {
		t.Fatal("throttle window must suppress repeat fires")
	}
	if hits != 1 {
		t.Fatalf("onHit fired %d times, want 1", hits)
	}

	// enforcement disabled: scan still finds values (facts must survive), but
	// hit() no longer fires the callback
	var off canaryRegistry
	offHits := 0
	off.onHit = func(value, host string) { offHits++ }
	off.set(false)
	off.register("7", []string{"sk-canary-1122"})
	if _, _, ok := off.scan("x sk-canary-1122 y"); !ok {
		t.Fatal("scan must work regardless of the enforcement switch")
	}
	if off.hit("sk-canary-1122", "h.example.com") {
		t.Fatal("hit callback must be suppressed while disabled")
	}
	if offHits != 0 {
		t.Fatalf("disabled registry fired onHit %d times", offHits)
	}

	// empty traffic short-circuits
	var empty canaryRegistry
	empty.set(true)
	empty.register("9", []string{"sk-canary-3344"})
	if _, _, ok := empty.scan(""); ok {
		t.Fatal("empty text must not match")
	}
}

// TestCanaryScanText mirrors the content-scan boundary: query+body in, headers
// out (deliberately — replaying the target's own leaked key in an auth header
// is legitimate VDP work).
func TestCanaryScanText(t *testing.T) {
	var tr Traffic
	got := tr.canaryScanText("a=1", []byte("body-bytes"))
	if !strings.Contains(got, "a=1") || !strings.Contains(got, "body-bytes") {
		t.Fatalf("scan text must include query and body, got %q", got)
	}
	big := make([]byte, contentScanCap+10)
	if got := tr.canaryScanText("", big); len(got) > contentScanCap+1 {
		t.Fatalf("body must be capped, got %d bytes", len(got))
	}
}
