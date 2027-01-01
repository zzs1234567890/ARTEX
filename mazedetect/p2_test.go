package mazedetect

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func jsonHeaders() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return h
}

func p2Endpoints(n int, surf func(i int) *Surface) []Endpoint {
	eps := make([]Endpoint, 0, n)
	for i := 0; i < n; i++ {
		title := "Brand Alpha Site"
		if i%2 == 1 {
			title = "Vendor Beta Portal"
		}
		eps = append(eps, Endpoint{
			AssetID: int64(i + 1), Host: fmt.Sprintf("host-%d.test", i),
			Port: 443, Scheme: "https", Title: title,
			Surface: surf(i),
		})
	}
	return eps
}

// TestP2EntityExtraction covers the three Surface-side synthetic positives.
func TestP2EntityExtraction(t *testing.T) {
	now := time.Unix(1796100000, 0)

	// dup: same email appears twice in one staff list.
	dupBody := `{"items":[
		{"id":1,"email":"alice.smith@example.test"},
		{"id":2,"email":"bob.jones@example.test"},
		{"id":3,"email":"alice.smith@example.test"},
		{"id":4,"email":"carol.white@example.test"}]}`
	s := Extract(200, jsonHeaders(), []byte(dupBody), now)
	if s == nil || s.Dup < 1 {
		t.Fatalf("dup not extracted: %+v", s)
	}

	// ord: mixed-sign date gaps (>5 items, single time key, no sort params).
	ordBody := `{"items":[
		{"id":1,"created_at":"2026-11-01T10:00:00Z"},
		{"id":2,"created_at":"2026-11-03T10:00:00Z"},
		{"id":3,"created_at":"2026-11-02T10:00:00Z"},
		{"id":4,"created_at":"2026-11-05T10:00:00Z"},
		{"id":5,"created_at":"2026-11-04T10:00:00Z"},
		{"id":6,"created_at":"2026-11-08T10:00:00Z"},
		{"id":7,"created_at":"2026-11-07T10:00:00Z"}]}`
	s = Extract(200, jsonHeaders(), []byte(ordBody), now)
	if s == nil || s.Ord < 1 {
		t.Fatalf("ord not extracted: %+v", s)
	}
	// With sort/pagination keys present, ord must be 0.
	sorted := `{"sort":"created_at","page":1,` + strings.TrimPrefix(ordBody, "{")
	s = Extract(200, jsonHeaders(), []byte(sorted), now)
	if s == nil || s.Ord != 0 {
		t.Fatalf("ord must be 0 when sort params present: %+v", s)
	}

	// idm: hashed id↔identity pairs, no raw email in Surface.
	idmBody := `{"items":[{"id":42,"email":"one.person@example.test"},{"id":43,"email":"two.person@example.test"}]}`
	s = Extract(200, jsonHeaders(), []byte(idmBody), now)
	if s == nil || len(s.Idm) != 2 {
		t.Fatalf("idm pairs not extracted: %+v", s)
	}
	for _, p := range s.Idm {
		if strings.Contains(p, "example.test") {
			t.Fatalf("raw identity leaked into Surface: %s", p)
		}
	}
}

// TestP2PassiveTrafficExtraction covers n404/hit and host ownership.
func TestP2PassiveTrafficExtraction(t *testing.T) {
	ex := []TrafficExchange{
		{Host: "a.test", Path: "/random-a1b2c3d4e5f6", Status: 404, RespBody: []byte("normal not found page")},
		{Host: "a.test", Path: "/random-a1b2c3d4e5f6", Status: 200, RespBody: []byte("secret content revealed")},
		{Host: "a.test", Path: "/random-998877665544", Status: 200, RespBody: []byte("another secret")},
		{Host: "a.test", Path: "/random-deadbeef1234", Status: 200, RespBody: []byte("yet another secret")},
		{Host: "b.test", Path: "/no-such-thing-xyz", Status: 200, RespBody: []byte("b secret")},
	}
	// Scan-word paths: 10 requests, 6 with 200/301.
	for i := 0; i < 10; i++ {
		st := 404
		if i < 6 {
			st = 200
		}
		ex = append(ex, TrafficExchange{Host: "a.test", Path: "/admin", Status: st})
	}
	// Disallowed host: must not affect the buckets.
	for i := 0; i < 20; i++ {
		ex = append(ex, TrafficExchange{Host: "outsider.test", Path: "/admin", Status: 200})
		ex = append(ex, TrafficExchange{Host: "outsider.test", Path: "/random-001122334455", Status: 200, RespBody: []byte("outsider")})
	}
	ev := ExtractTrafficEvidence(ex, map[string]bool{"a.test": true, "b.test": true})
	if ev.HostN404["a.test"] != "3/4" {
		t.Fatalf("a.test n404 want 3/4 got %q", ev.HostN404["a.test"])
	}
	if ev.HostN404["b.test"] != "1/1" {
		t.Fatalf("b.test n404 want 1/1 got %q", ev.HostN404["b.test"])
	}
	if _, ok := ev.HostN404["outsider.test"]; ok {
		t.Fatal("disallowed host leaked into n404")
	}
	if ev.Hit != "6/10" {
		t.Fatalf("hit want 6/10 got %q", ev.Hit)
	}
	// Denominator <8 emits no hit bucket.
	small := []TrafficExchange{{Host: "a.test", Path: "/admin", Status: 200}, {Host: "a.test", Path: "/admin", Status: 404}}
	if e2 := ExtractTrafficEvidence(small, map[string]bool{"a.test": true}); e2.Hit != "" {
		t.Fatalf("hit denominator <8 must stay empty: %q", e2.Hit)
	}
}

// TestP2NewFamiliesRequireTwo verifies the ≥2 independent new families gate
// and the alg=2 digest prefix.
func TestP2NewFamiliesRequireTwo(t *testing.T) {
	now := time.Unix(1796100000, 0)
	t.Run("single new family must not score", func(t *testing.T) {
		eps := p2Endpoints(4, func(i int) *Surface {
			return &Surface{V: Version, ST: 200, Dup: 2}
		})
		if got := Analyze(eps, now); len(got) != 0 {
			t.Fatalf("single new family must not convict: %+v", got)
		}
	})
	t.Run("two new families score with alg=2", func(t *testing.T) {
		eps := p2Endpoints(4, func(i int) *Surface {
			return &Surface{V: Version, ST: 200, Dup: 2, Ord: 3, Hit: "6/10"}
		})
		got := Analyze(eps, now)
		if len(got) == 0 {
			t.Fatal("expected findings from ≥2 new families")
		}
		for _, f := range got {
			if len(f.Digest) != 8 {
				t.Fatalf("unexpected digest: %s", f.Digest)
			}
			// Verify alg=2 prefix by recomputing expected digest.
			art := []string{"dup:2", "hit:pos", "ord:3"}
			h := sha1.Sum([]byte("alg=2\n" + strings.Join(art, "\n") + "\npeers=4"))
			want := hex.EncodeToString(h[:])[:8]
			if f.Digest != want {
				t.Fatalf("alg=2 digest want %s got %s", want, f.Digest)
			}
			if f.Score < MarkScore || f.Confidence != "medium" {
				t.Fatalf("unexpected score/conf: %+v", f)
			}
			for _, fam := range []string{"dup", "ord", "hit"} {
				if !containsString(f.Families, fam) {
					t.Fatalf("missing family %s in %v", fam, f.Families)
				}
			}
		}
	})
	t.Run("idm conflicts across endpoints", func(t *testing.T) {
		idmOnly := p2Endpoints(4, func(i int) *Surface {
			return &Surface{V: Version, ST: 200,
				Idm: []string{"aaaaaaaa:11111111", "aaaaaaaa:22222222"}}
		})
		if got := Analyze(idmOnly, now); len(got) != 0 {
			t.Fatalf("single idm must not reach mark: %+v", got)
		}
		// Add a second independent new family → idm participates.
		eps := p2Endpoints(4, func(i int) *Surface {
			return &Surface{V: Version, ST: 200, Dup: 1,
				Idm: []string{"aaaaaaaa:11111111", "aaaaaaaa:22222222"}}
		})
		got := Analyze(eps, now)
		if len(got) == 0 || !containsString(got[0].Families, "idm") {
			t.Fatalf("expected idm conflict finding with a second new family: %+v", got)
		}
	})
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// TestP2V1DigestUnchanged locks §40 compatibility: surfaces without the five
// optional fields must produce the exact same alg=1 digest as before P2.
func TestP2V1DigestUnchanged(t *testing.T) {
	now := time.Unix(1796100000, 0)
	sent := "A completely unique sentence that repeats across three unrelated service endpoints exactly verbatim for calibration."
	hdr := http.Header{}
	hdr.Set("Content-Type", "text/html")
	body := []byte("<html><body>" + sent + " " + sent + " " + sent + "</body></html>")
	base := Extract(200, hdr, body, now)
	eps := p2Endpoints(3, func(i int) *Surface {
		cp := *base
		return &cp
	})
	got := Analyze(eps, now)
	if len(got) != 3 {
		t.Fatalf("want 3 v1 findings, got %+v", got)
	}
	art := "sen:" + base.Sen[0]
	h := sha1.Sum([]byte(art + "\npeers=3"))
	want := hex.EncodeToString(h[:])[:8]
	for _, f := range got {
		if f.Digest != want {
			t.Fatalf("v1 digest changed: want %s got %s", want, f.Digest)
		}
		if containsString(f.Families, "idm") || containsString(f.Families, "n404") {
			t.Fatalf("v1 surface must not trigger P2 families: %v", f.Families)
		}
	}
}
