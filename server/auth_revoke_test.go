package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

var testJWTKey = []byte("0123456789abcdef0123456789abcdef")

func authReq(tok, path string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func TestRevokedJWT401(t *testing.T) {
	s := &Server{jwtKey: testJWTKey}
	tok, jti, err := signJWTFor(s.jwtKey, artexUser)
	if err != nil {
		t.Fatal(err)
	}
	s.trackJWT(jti, artexUser)
	gate := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	gate.ServeHTTP(w, authReq(tok, "/api/tools"))
	if w.Code != http.StatusOK {
		t.Fatalf("fresh token: status=%d body=%s", w.Code, w.Body.String())
	}

	if n := s.revokeUser(artexUser); n != 1 {
		t.Fatalf("revoked %d tokens, want 1", n)
	}
	w = httptest.NewRecorder()
	gate.ServeHTTP(w, authReq(tok, "/api/tools"))
	if w.Code != http.StatusUnauthorized { // 401
		t.Fatalf("revoked token: status=%d want 401 body=%s", w.Code, w.Body.String())
	}
}

func TestChangePasswordRequiresJWT(t *testing.T) {
	s := &Server{jwtKey: testJWTKey}
	gate := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// change-password is no longer in the anonymous whitelist.
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, httptest.NewRequest("POST", "/api/auth/change-password", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous change-password: status=%d want 401", w.Code)
	}

	// Bootstrap routes + health must stay anonymous.
	for _, p := range []string{"/api/auth/status", "/api/auth/login", "/api/auth/init", "/api/health"} {
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s should be anonymous, got %d", p, w.Code)
		}
	}
}

func TestRevokeAllUserTokens(t *testing.T) {
	s := &Server{jwtKey: testJWTKey}
	toks := make([]string, 3)
	for i := range toks {
		tok, jti, err := signJWTFor(s.jwtKey, artexUser)
		if err != nil {
			t.Fatal(err)
		}
		s.trackJWT(jti, artexUser)
		toks[i] = tok
	}
	if n := s.revokeUser(artexUser); n != len(toks) {
		t.Fatalf("revoked %d tokens, want %d", n, len(toks))
	}
	for i, tok := range toks {
		if _, err := s.authenticate(authReq(tok, "/api/tools")); err == nil {
			t.Fatalf("token %d still accepted after revokeUser", i)
		}
	}
}

// TestLegacyTokenWithoutJTIRejected pins the strict-jti upgrade decision:
// tokens minted by the pre-v8-G build have no jti and can't be revoked, so
// they must be rejected (user re-logs in once).
func TestLegacyTokenWithoutJTIRejected(t *testing.T) {
	s := &Server{jwtKey: testJWTKey}
	legacy, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   artexUser,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.authenticate(authReq(legacy, "/api/tools")); err == nil {
		t.Fatal("legacy token without jti accepted — session cannot be revoked")
	}
}

// TestAuthSessionRevocationPersistsPG pins §38.2: a revocation must survive a
// process restart — a fresh Server (empty in-memory maps) hydrating from the
// DB still rejects the revoked jti, and a post-restart revokeUser() revokes a
// session that was only known in the DB (minted before the restart).
func TestAuthSessionRevocationPersistsPG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("no PG: %v", err)
	}
	jtiA, jtiB := fmt.Sprintf("test-revoke-persist-a-%d", time.Now().UnixNano()),
		fmt.Sprintf("test-revoke-persist-b-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM auth_sessions WHERE jti IN ($1,$2)`, jtiA, jtiB)
	})

	// Process 1: session A issued and revoked (password change) before restart.
	s1 := &Server{jwtKey: testJWTKey, m: &Manager{pg: pg}}
	s1.trackJWT(jtiA, artexUser)
	if n := s1.revokeUser(artexUser); n < 1 {
		t.Fatalf("revoked %d, want >=1", n)
	}

	// Process 2 (fresh memory): hydrated set must still reject A.
	s2 := &Server{jwtKey: testJWTKey, m: &Manager{pg: pg}}
	s2.hydrateAuthSessions()
	if !s2.isRevoked(jtiA) {
		t.Fatal("revoked jti not restored after restart")
	}

	// Session B minted before a restart, then revoked after the restart: the
	// fresh process has no in-memory jtiOwners for it, but auth_sessions does.
	s2.trackJWT(jtiB, artexUser)
	s3 := &Server{jwtKey: testJWTKey, m: &Manager{pg: pg}}
	s3.hydrateAuthSessions()
	if n := s3.revokeUser(artexUser); n < 1 {
		t.Fatalf("post-restart revoke hit %d sessions, want >=1 (DB-known session)", n)
	}
	if !s3.isRevoked(jtiB) {
		t.Fatal("session minted before restart survived a post-restart revocation")
	}
}
