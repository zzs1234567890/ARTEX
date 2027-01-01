package mazedetect

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func hdr(ct string, extra map[string][]string) http.Header {
	h := http.Header{}
	if ct != "" {
		h.Set("Content-Type", ct)
	}
	for k, vs := range extra {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	return h
}

func setHeaders(pairs ...string) map[string][]string {
	m := map[string][]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = append(m[pairs[i]], pairs[i+1])
	}
	return m
}

func sentHash(s string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.Join(strings.Fields(s), " "))))
	return base64.RawStdEncoding.EncodeToString(sum[:16])
}

const (
	fixS1 = "The requested workspace resource could not be located in this deployment please verify the identifier and retry"
	fixS2 = "Generated records are synchronized across every regional gateway node by the scheduler without manual approval"
)

func TestExtractHTMLSurface(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	body := `<!doctype html><html><head><title>Gateway Portal</title>
<script>var ignored = "This script sentence is definitely long enough to be extracted but must not be included";</script>
</head><body>
<p>` + fixS1 + `.</p>
<p>` + fixS2 + `.</p>
<p>` + `This page belongs only to the alpha deployment and has a completely unique long sentence for testing purposes.` + `</p>
<p>All rights reserved by Example Corp. This boilerplate privacy policy sentence is long enough but must be filtered out.</p>
<span>token twk_AbCdEfGhIjKlMnOpQrStUvWx here</span>
<span>public ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 ignored</span>
<span>bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefg ignored</span>
<span>date 2024-03-15</span>
</body></html>`
	headers := hdr("text/html; charset=utf-8", setHeaders(
		"Server", "nginx/1.18.0",
		"X-Powered-By", "PHP/8.1",
		"X-Tenant-Key", "12345678abcd",
		"X-Frame-Options", "DENY",
		"X-Cache", "HIT",
		"Set-Cookie", "PHPSESSID=abc123; path=/",
		"Set-Cookie", "dsg_vh=tenant-9; path=/",
		"Set-Cookie", "_abck=xyz; path=/",
		"Server-Timing", "cfRequestDuration;dur=12",
	))
	s := Extract(200, headers, []byte(body), now)
	if s == nil {
		t.Fatal("expected non-nil surface for text/html")
	}
	if s.V != Version || s.ST != 200 || s.CT != "text/html" {
		t.Fatalf("bad header fields: %+v", s)
	}
	if s.Srv != "nginx/1.18.0" || s.PB != "php/8.1" {
		t.Fatalf("srv=%q pb=%q", s.Srv, s.PB)
	}
	if s.Hdr == "" {
		t.Fatal("expected header-set hash for >=4 filtered headers")
	}
	// Xh: custom header kept with value shape; generic/CDN headers dropped.
	if len(s.Xh) != 1 || s.Xh[0] != "x-tenant-key:H" {
		t.Fatalf("xh=%v", s.Xh)
	}
	// Ck: vendor/session names dropped, business cookie kept.
	if len(s.Ck) != 1 || s.Ck[0] != "dsg_vh" {
		t.Fatalf("ck=%v", s.Ck)
	}
	// Tok: private prefix kept, public prefix dropped, JWT/bearer dropped.
	foundTwk := false
	for _, tok := range s.Tok {
		if tok == "twk:24:alnum" {
			foundTwk = true
		}
		if strings.HasPrefix(tok, "ghp") || strings.HasPrefix(tok, "eyj") || strings.HasPrefix(tok, "bearer") {
			t.Fatalf("public/JWT token leaked into surface: %v", s.Tok)
		}
	}
	if !foundTwk {
		t.Fatalf("twk token shape missing: %v", s.Tok)
	}
	// Sen: both shared sentences hashed; script content and boilerplate dropped.
	has := map[string]bool{}
	for _, h := range s.Sen {
		has[h] = true
	}
	if !has[sentHash(fixS1)] || !has[sentHash(fixS2)] {
		t.Fatalf("shared sentence hashes missing: %v", s.Sen)
	}
	for _, h := range s.Sen {
		if h == sentHash("This script sentence is definitely long enough to be extracted but must not be included") {
			t.Fatal("script content must not be extracted as sentence")
		}
		if h == sentHash("This boilerplate privacy policy sentence is long enough but must be filtered out.") {
			t.Fatal("boilerplate sentence must be dropped")
		}
	}
	// Nd = 2024-03-15 unix day.
	wantNd := time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC).Unix() / 86400
	if s.Nd != wantNd {
		t.Fatalf("nd=%d want %d", s.Nd, wantNd)
	}
	if s.Bh == "" || s.JB || s.Err != "" || s.Hm != "" {
		t.Fatalf("unexpected fields: bh=%q jb=%v err=%q hm=%q", s.Bh, s.JB, s.Err, s.Hm)
	}
}

func TestExtractJSONAndBroken(t *testing.T) {
	now := time.Unix(1796000000, 0)
	body := `{"status":"ok","total":327,"items":[
		{"id":1,"created_at":"2026-11-01 00:00:00"},
		{"id":2,"created_at":"2026-11-01 00:05:00"},
		{"id":3,"created_at":"2026-11-01 00:10:00"},
		{"id":4,"created_at":"2026-11-01 00:15:00"},
		{"id":5,"created_at":"2026-11-01 00:20:00"}]}`
	s := Extract(200, hdr("application/json; charset=utf-8", nil), []byte(body), now)
	if s == nil {
		t.Fatal("nil surface for json")
	}
	if len(s.Tot) == 0 || s.Tot[0] != 327 {
		t.Fatalf("tot=%v", s.Tot)
	}
	if s.Cad != 300 {
		t.Fatalf("cad=%d want 300", s.Cad)
	}
	if s.Err == "" {
		t.Fatal("json with status key must produce an error skeleton hash")
	}
	if s.JB {
		t.Fatal("valid json marked broken")
	}

	broken := Extract(500, hdr("application/json", nil), []byte(`{"access":"twk_AbCdEfGhIjKlMnOpQrStUvWx","x":`), now)
	if broken == nil || !broken.JB || broken.ST != 500 {
		t.Fatalf("broken json: %+v", broken)
	}
	if len(broken.Tok) != 1 || broken.Tok[0] != "twk:24:alnum" {
		t.Fatalf("broken json tokens: %v", broken.Tok)
	}
}

func TestExtractNonTextual(t *testing.T) {
	now := time.Unix(1796000000, 0)
	cases := []struct {
		ct   string
		body []byte
	}{
		{"image/png", []byte{0x89, 'P', 'N', 'G', 0, 0, 0}},
		{"application/octet-stream", []byte("hello world")},
		{"font/woff2", []byte("wOF2")},
		{"text/html", []byte("abc\x00def")},
	}
	for _, c := range cases {
		if got := Extract(200, hdr(c.ct, nil), c.body, now); got != nil {
			t.Fatalf("ct=%q: expected nil surface, got %+v", c.ct, got)
		}
	}
	// Empty content-type with plain body is treated as text.
	if got := Extract(200, hdr("", nil), []byte("plain text body without a content type"), now); got == nil {
		t.Fatal("plain body without content-type should be textual")
	}
}

func TestHeaderPageMismatch(t *testing.T) {
	now := time.Unix(1796000000, 0)
	nginx404 := `<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0</center></body></html>`
	if s := Extract(404, hdr("text/html", setHeaders("Server", "Apache/2.4")), []byte(nginx404), now); s == nil || s.Hm != "nginx|apache" {
		t.Fatalf("expected nginx|apache mismatch, got %+v", s)
	}
	if s := Extract(404, hdr("text/html", nil), []byte(nginx404), now); s == nil || s.Hm != "nginx|none" {
		t.Fatalf("expected nginx|none mismatch, got %+v", s)
	}
	if s := Extract(404, hdr("text/html", setHeaders("Server", "nginx/1.18.0")), []byte(nginx404), now); s == nil || s.Hm != "" {
		t.Fatalf("matching nginx page must not flag mismatch, got %+v", s)
	}
}

func TestTitleBucketAndServerFamily(t *testing.T) {
	if b := TitleBucket("  Gateway Portal 2026 (Staging)! "); b != "gateway portal" {
		t.Fatalf("bucket=%q", b)
	}
	if b := TitleBucket(""); b != "?" {
		t.Fatalf("empty bucket=%q", b)
	}
	if b := TitleBucket("控制台 首页 2026"); b != "控制台 首页" {
		t.Fatalf("cjk bucket=%q", b)
	}
	cases := map[string]string{
		"nginx/1.18.0":       "nginx",
		"openresty/1.21":     "nginx",
		"Apache/2.4.41":      "apache",
		"Apache-Coyote/1.1":  "tomcat",
		"Microsoft-IIS/10.0": "iis",
		"cloudflare":         "cloudflare",
		"AkamaiGHost":        "akamai",
		"AmazonS3":           "amazons3",
		"":                   "",
	}
	for in, want := range cases {
		if got := ServerFamily(in); got != want {
			t.Fatalf("ServerFamily(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSurfaceBudget(t *testing.T) {
	now := time.Unix(1796000000, 0)
	var b strings.Builder
	for i := 0; i < 80; i++ {
		b.WriteString("This is a unique long sentence number ")
		b.WriteString(strings.Repeat("word", 1+i%5))
		b.WriteString(" padded to exceed the forty character minimum boundary easily. ")
	}
	s := Extract(200, hdr("text/plain", nil), []byte(b.String()), now)
	if s == nil {
		t.Fatal("nil surface")
	}
	if len(s.Sen) > 32 {
		t.Fatalf("sen cap=%d", len(s.Sen))
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > MaxSurfaceBytes {
		t.Fatalf("surface json %d bytes > %d", len(raw), MaxSurfaceBytes)
	}
}

// --- Analyze fixtures ---

func mazeJSONPage(title, token, code string) *Surface {
	body := `{"error":{"message":"` + fixS1 + `","detail":"` + fixS2 + `","trace":"` + token + `","code":"` + code + `"}}`
	h := hdr("application/json", setHeaders("Server", "nginx/1.18.0", "X-Request-Id", "r-1"))
	return Extract(404, h, []byte(body), time.Unix(1796000000, 0))
}

func htmlPage(title, shared, unique string) *Surface {
	body := `<!doctype html><html><head><title>` + title + `</title></head><body><p>` + shared + `.</p><p>` + unique + `.</p></body></html>`
	h := hdr("text/html", setHeaders("Server", "nginx/1.18.0", "X-Powered-By", "PHP/8.1", "Cache-Control", "no-store"))
	return Extract(200, h, []byte(body), time.Unix(1796000000, 50))
}

func ep(assetID int64, title string, s *Surface) Endpoint {
	return Endpoint{AssetID: assetID, URL: "http://h", Host: "h", Port: 443, Scheme: "https", Title: title, Surface: s}
}

func TestAnalyzePositiveHighMultiFamily(t *testing.T) {
	titles := []string{"Alpha Console", "Beta Vault", "Gamma Tracker", "Delta Registry", "Epsilon Artifacts"}
	eps := make([]Endpoint, 0, len(titles))
	for i, title := range titles {
		eps = append(eps, ep(int64(i+1), title, mazeJSONPage(title, "twk_AbCdEfGhIjKlMnOpQrStUvWx", "code")))
	}
	now := time.Unix(1796100000, 0)
	fs := Analyze(eps, now)
	if len(fs) != len(eps) {
		t.Fatalf("want %d findings, got %d: %+v", len(eps), len(fs), fs)
	}
	for _, f := range fs {
		if f.Score < HighScore || f.Confidence != "high" {
			t.Fatalf("expected high finding, got %+v", f)
		}
		if f.Peers != len(eps) {
			t.Fatalf("peers=%d want %d", f.Peers, len(eps))
		}
		joined := strings.Join(f.Families, ",")
		if !strings.Contains(joined, "sen") || !strings.Contains(joined, "tok") || !strings.Contains(joined, "err") {
			t.Fatalf("families=%v want sen,tok,err", f.Families)
		}
	}
	// Digest must not depend on probe time.
	for i := range eps {
		eps[i].Surface.At += 9999
	}
	fs2 := Analyze(eps, now.Add(48*time.Hour))
	if len(fs2) != len(fs) {
		t.Fatal("findings changed with probe time")
	}
	for i := range fs {
		if fs[i].Digest != fs2[i].Digest {
			t.Fatalf("digest depends on surface.at: %s vs %s", fs[i].Digest, fs2[i].Digest)
		}
	}
}

func TestAnalyzePositiveSentenceOnlyMedium(t *testing.T) {
	uniques := []string{
		"The alpha node publishes inventory snapshots that are unique to this particular host and never repeated elsewhere",
		"The beta node publishes billing summaries that are unique to this particular host and never repeated elsewhere",
		"The gamma node publishes shipment ledgers that are unique to this particular host and never repeated elsewhere",
	}
	eps := make([]Endpoint, 0, 3)
	for i, title := range []string{"Alpha Portal", "Beta Portal", "Gamma Portal"} {
		eps = append(eps, ep(int64(i+1), title, htmlPage(title, fixS1, uniques[i])))
	}
	fs := Analyze(eps, time.Unix(1796100000, 0))
	if len(fs) != 3 {
		t.Fatalf("want 3 findings, got %d", len(fs))
	}
	for _, f := range fs {
		if f.Score != 0.45 || f.Confidence != "medium" {
			t.Fatalf("want 0.45/medium, got %+v", f)
		}
		if len(f.Families) != 1 || f.Families[0] != "sen" {
			t.Fatalf("families=%v", f.Families)
		}
	}
}

func TestAnalyzePositiveTokenPlusBroken(t *testing.T) {
	eps := make([]Endpoint, 0, 3)
	for i, title := range []string{"Alpha Api", "Beta Api", "Gamma Api"} {
		body := `{"access":"twk_AbCdEfGhIjKlMnOpQrStUvWx","broken":`
		s := Extract(500, hdr("application/json", setHeaders("Server", "nginx/1.18.0")), []byte(body), time.Unix(1796000000, 0))
		if s == nil || !s.JB {
			t.Fatalf("fixture must be broken json: %+v", s)
		}
		eps = append(eps, ep(int64(i+1), title, s))
	}
	fs := Analyze(eps, time.Unix(1796100000, 0))
	if len(fs) != 3 {
		t.Fatalf("want 3 findings, got %d", len(fs))
	}
	for _, f := range fs {
		if f.Score != 0.45 || f.Confidence != "medium" {
			t.Fatalf("want 0.45/medium (tok .35 + jb .10), got %+v", f)
		}
		if len(f.Families) != 1 || f.Families[0] != "tok" {
			t.Fatalf("families=%v", f.Families)
		}
	}
}

func TestAnalyzeNegativeRealWorldShares(t *testing.T) {
	now := time.Unix(1796100000, 0)

	// ① 3 endpoints same nginx header set, different titles → no finding.
	{
		eps := make([]Endpoint, 0, 3)
		for i, title := range []string{"Alpha Shop", "Beta News", "Gamma Blog"} {
			body := `<!doctype html><html><head><title>` + title + `</title></head><body><p>` +
				`The endpoint ` + title + ` serves a unique catalog page that shares nothing with the other endpoints in this test.` +
				`</p></body></html>`
			h := hdr("text/html", setHeaders("Server", "nginx/1.18.0", "Content-Encoding", "gzip", "Vary", "Accept-Encoding", "Cache-Control", "max-age=60"))
			eps = append(eps, ep(int64(i+1), title, Extract(200, h, []byte(body), now)))
		}
		if fs := Analyze(eps, now); len(fs) != 0 {
			t.Fatalf("same nginx header set must not be flagged: %+v", fs)
		}
	}

	// ② 3 endpoints shared PHPSESSID / bm_sz → vendor/session cookies excluded.
	{
		eps := make([]Endpoint, 0, 3)
		for i, title := range []string{"Alpha Shop", "Beta News", "Gamma Blog"} {
			body := `<!doctype html><html><head><title>` + title + `</title></head><body><p>` +
				`The endpoint ` + title + ` serves a unique catalog page that shares nothing with the other endpoints in this test.` +
				`</p></body></html>`
			h := hdr("text/html", setHeaders("Server", "nginx/1.18.0", "Set-Cookie", "PHPSESSID=abc; path=/", "Set-Cookie", "bm_sz=xyz; path=/"))
			eps = append(eps, ep(int64(i+1), title, Extract(200, h, []byte(body), now)))
		}
		if fs := Analyze(eps, now); len(fs) != 0 {
			t.Fatalf("session/CDN cookies must not be flagged: %+v", fs)
		}
	}

	// ③ 3 endpoints of one company sharing a business cookie (dsg_vh) → 0.15 only.
	{
		eps := make([]Endpoint, 0, 3)
		for i, title := range []string{"Alpha Shop", "Beta News", "Gamma Blog"} {
			body := `<!doctype html><html><head><title>` + title + `</title></head><body><p>` +
				"This page for " + title + " has no shared sentence with any other endpoint in this fixture at all today." +
				`</p><p>Unique local copy for ` + title + ` that differs from every other page in the whole fixture and stays that way.</p></body></html>`
			h := hdr("text/html", setHeaders("Server", "nginx/1.18.0", "X-Powered-By", "PHP/8.1", "Cache-Control", "no-store", "Set-Cookie", "dsg_vh=1"))
			eps = append(eps, ep(int64(i+1), title, Extract(200, h, []byte(body), now)))
		}
		fs := Analyze(eps, now)
		if len(fs) != 0 {
			t.Fatalf("shared business cookie alone (0.15) must not be flagged: %+v", fs)
		}
	}

	// ④ 3 endpoints same gateway error skeleton (0.30) + same headers → < 0.40.
	{
		eps := make([]Endpoint, 0, 3)
		for i, title := range []string{"Alpha Shop", "Beta News", "Gamma Blog"} {
			body := `{"error":{"code":"not_found","message":"resource missing"}}`
			h := hdr("application/json", setHeaders("Server", "nginx/1.18.0", "X-Powered-By", "Express"))
			eps = append(eps, ep(int64(i+1), title, Extract(404, h, []byte(body), now)))
		}
		if fs := Analyze(eps, now); len(fs) != 0 {
			t.Fatalf("shared gateway error skeleton (0.30) must stay below mark: %+v", fs)
		}
	}

	// ⑤ 2 endpoints sharing 3 families → below the >=3 endpoints gate.
	{
		a := mazeJSONPage("Alpha Vault", "twk_AbCdEfGhIjKlMnOpQrStUvWx", "x")
		b := mazeJSONPage("Beta Vault", "twk_AbCdEfGhIjKlMnOpQrStUvWx", "x")
		if fs := Analyze([]Endpoint{ep(1, "Alpha Vault", a), ep(2, "Beta Vault", b)}, now); len(fs) != 0 {
			t.Fatalf("two endpoints must never be flagged: %+v", fs)
		}
	}
}

func TestAnalyzeDedupKeepsLatestProbe(t *testing.T) {
	now := time.Unix(1796100000, 0)
	shared := []string{"Alpha Vault", "Beta Vault", "Gamma Vault"}
	eps := []Endpoint{
		ep(1, shared[0], mazeJSONPage(shared[0], "twk_AbCdEfGhIjKlMnOpQrStUvWx", "x")),
		ep(2, shared[1], mazeJSONPage(shared[1], "twk_AbCdEfGhIjKlMnOpQrStUvWx", "x")),
		ep(3, shared[2], mazeJSONPage(shared[2], "twk_AbCdEfGhIjKlMnOpQrStUvWx", "x")),
	}
	// Same endpoint 1 probed later with a clean, unrelated page: latest wins.
	clean := Extract(200, hdr("text/html", nil), []byte(`<html><head><title>Alpha Vault</title></head><body><p>Completely unrelated latest content unique to this single endpoint and not shared anywhere at all.</p></body></html>`), time.Unix(1796000999, 0))
	eps = append(eps, ep(1, shared[0], clean))
	if fs := Analyze(eps, now); len(fs) != 0 {
		t.Fatalf("dedupe should keep the latest probe (clean) and drop below 3 peers: %+v", fs)
	}
}

func TestAnalyzeDigestChangesWithPeers(t *testing.T) {
	now := time.Unix(1796100000, 0)
	mk := func(n int) []Endpoint {
		titles := []string{"Alpha Vault", "Beta Vault", "Gamma Vault", "Delta Vault"}
		eps := make([]Endpoint, 0, n)
		for i := 0; i < n; i++ {
			s := mazeJSONPage(titles[i], "twk_AbCdEfGhIjKlMnOpQrStUvWx", "x")
			s.At = int64(1796000000 + i)
			eps = append(eps, ep(int64(i+1), titles[i], s))
		}
		return eps
	}
	f3 := Analyze(mk(3), now)
	f4 := Analyze(mk(4), now)
	if len(f3) != 3 || len(f4) != 4 {
		t.Fatalf("unexpected findings counts: %d %d", len(f3), len(f4))
	}
	if f3[0].Digest == f4[0].Digest {
		t.Fatal("digest must change when the peer cluster grows")
	}
}
