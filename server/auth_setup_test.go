package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLoginLimiter covers the CVE-2026-140422 follow-up hardening: within the
// window the first loginFailMax failures stay allowed, the next attempt is
// blocked; a success resets; old failures age out of the window.
func TestLoginLimiter(t *testing.T) {
	l := newLoginLimiter()
	ip := "203.0.113.9"
	for i := 0; i < loginFailMax; i++ {
		if l.blocked(ip) {
			t.Fatalf("attempt %d must not be blocked yet", i+1)
		}
		l.recordFailure(ip)
	}
	if !l.blocked(ip) {
		t.Fatal("past the failure cap the IP must be blocked")
	}
	// other IPs unaffected
	if l.blocked("198.51.100.7") {
		t.Fatal("limiter is per-IP")
	}
	// success clears
	l.reset(ip)
	if l.blocked(ip) {
		t.Fatal("reset must clear the failure window")
	}
	// aged failures stop blocking
	for i := 0; i < loginFailMax; i++ {
		l.recordFailure(ip)
	}
	l.mu.Lock()
	for i := range l.fails[ip] {
		l.fails[ip][i] = time.Now().Add(-2 * loginFailWindow)
	}
	l.mu.Unlock()
	if l.blocked(ip) {
		t.Fatal("failures outside the window must not block")
	}
}

// TestSetupTokenLifecycle covers token generation, constant enforcement and
// consumption: token file created only while uninitialized; matching token
// passes; consumption deletes the file and clears the copy.
func TestSetupTokenLifecycle(t *testing.T) {
	dir := t.TempDir()
	s := &Server{loginLimiter: newLoginLimiter()}

	tok, err := genSetupToken()
	if err != nil || len(tok) != 24 {
		t.Fatalf("genSetupToken = %q err=%v", tok, err)
	}
	path := filepath.Join(dir, setupTokenFilename)
	if err := os.WriteFile(path, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	s.setupToken = tok
	s.setupTokenPath = path

	rr := &stubResponseRecorder{header: http.Header{}}
	if !s.requireSetupToken(rr, tok) {
		t.Fatal("matching token must pass")
	}
	s.setupToken = tok // requireSetupToken must not consume on its own
	if s.requireSetupToken(rr, "wrong-token") {
		t.Fatal("wrong token must be rejected")
	}
	if rr.code != 403 {
		t.Fatalf("wrong token status = %d, want 403", rr.code)
	}

	s.consumeSetupToken()
	if s.setupToken != "" || s.setupTokenPath != "" {
		t.Fatal("consumption must clear both fields")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("token file must be deleted after init")
	}
	if !s.requireSetupToken(rr, "") {
		t.Fatal("with no token installed the guard must be a no-op (password check covers it)")
	}
}

// stubResponseRecorder 是httptest.ResponseRecorder 的最小替身（避免引 net/http/httptest
// 之外的依赖差异——这里只用到 Header/WriteHeader/Write）。
type stubResponseRecorder struct {
	header http.Header
	code   int
	body   []byte
}

func (r *stubResponseRecorder) Header() http.Header { return r.header }
func (r *stubResponseRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}
func (r *stubResponseRecorder) Write(b []byte) (int, error) {
	r.body = append(r.body, b...)
	return len(b), nil
}
