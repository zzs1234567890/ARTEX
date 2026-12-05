package server

import (
	"fmt"
	"log"
	"net/http"
)

const artexUser = "ARTEX"

// trackJWT registers an issued jti with its subject so it can be revoked by
// user. Called by login/init only; direct signJWT callers (tests) don't need
// revocation and remain valid because requireAuth checks only the revoked set.
func (s *Server) trackJWT(jti, user string) {
	if jti == "" {
		return
	}
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	if s.jtiOwners == nil {
		s.jtiOwners = map[string]string{}
	}
	s.jtiOwners[jti] = user
}

// isRevoked reports whether a jti has been revoked. A token without jti is
// rejected (strict): every issued session must be revocable (v8-G).
func (s *Server) isRevoked(jti string) bool {
	if jti == "" {
		return true
	}
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	return s.revoked[jti]
}

// revokeUser revokes every known live jti belonging to user. In-memory only —
// like loginLimiter, the set is cleared on restart (accepted per plan §34).
func (s *Server) revokeUser(user string) int {
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	if s.revoked == nil {
		s.revoked = map[string]bool{}
	}
	n := 0
	for jti, u := range s.jtiOwners {
		if u == user && !s.revoked[jti] {
			s.revoked[jti] = true
			n++
		}
	}
	return n
}

// authenticate validates the presented token (signature, expiry, jti presence)
// and its live revocation state. requireAuth and the change-password handler
// both use it so revocation can't be skipped by a route-whitelist mistake.
func (s *Server) authenticate(r *http.Request) (*artexClaims, error) {
	tok := extractToken(r)
	if tok == "" {
		return nil, fmt.Errorf("未授权")
	}
	c, err := parseJWT(tok, s.jwtKey)
	if err != nil || c.JTI == "" {
		return nil, fmt.Errorf("token 无效或已过期")
	}
	if s.isRevoked(c.JTI) {
		return nil, fmt.Errorf("登录已失效，请重新登录")
	}
	return c, nil
}

// revokeUserAndLog is a thin wrapper for the admin password-change path.
func (s *Server) revokeUserAndLog(user string) {
	if n := s.revokeUser(user); n > 0 {
		log.Printf("[auth] 用户 %s 密码已修改，撤销 %d 个会话 token", user, n)
	}
}
