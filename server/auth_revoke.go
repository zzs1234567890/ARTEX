package server

import (
	"fmt"
	"log"
	"net/http"
	"time"
)

const artexUser = "ARTEX"

// trackJWT registers an issued jti with its subject so it can be revoked by
// user. Called by login/init only; direct signJWT callers (tests) don't need
// revocation and remain valid because requireAuth checks only the revoked set.
// §38.2: also persisted to auth_sessions so a revocation issued after a process
// restart can still find sessions minted before it (best-effort).
func (s *Server) trackJWT(jti, user string) {
	if jti == "" {
		return
	}
	s.revokedMu.Lock()
	if s.jtiOwners == nil {
		s.jtiOwners = map[string]string{}
	}
	s.jtiOwners[jti] = user
	s.revokedMu.Unlock()

	if s.m != nil && s.m.pg != nil {
		if err := s.m.pg.TrackAuthSession(jti, user, time.Now().Add(jwtTTL)); err != nil {
			log.Printf("[auth] 会话登记落库失败（仅影响跨重启撤销）: %v", err)
		}
	}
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

// revokeUser revokes every known live jti belonging to user. §38.2: the in-memory
// set is mirrored into auth_sessions so the revocation survives a restart
// (previously "restart resurrects pre-change tokens" was a documented boundary).
func (s *Server) revokeUser(user string) int {
	s.revokedMu.Lock()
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
	s.revokedMu.Unlock()

	if s.m != nil && s.m.pg != nil {
		jtis, err := s.m.pg.RevokeAuthSessions(user)
		if err != nil {
			log.Printf("[auth] 持久化撤销失败（本次仅内存生效）: %v", err)
		} else if len(jtis) > 0 {
			s.revokedMu.Lock()
			for _, jti := range jtis {
				if !s.revoked[jti] {
					s.revoked[jti] = true
					n++
				}
			}
			s.revokedMu.Unlock()
		}
	}
	return n
}

// hydrateAuthSessions loads persisted revocations into memory at startup
// (§38.2) so password-change revocations survive a process restart. Failure is
// logged and degrades to the old in-memory-only behaviour.
func (s *Server) hydrateAuthSessions() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	jtis, err := s.m.pg.ListRevokedAuthSessions()
	if err != nil {
		log.Printf("[auth] 载入持久化撤销集失败: %v", err)
		return
	}
	if len(jtis) > 0 {
		s.revokedMu.Lock()
		if s.revoked == nil {
			s.revoked = map[string]bool{}
		}
		for _, jti := range jtis {
			s.revoked[jti] = true
		}
		s.revokedMu.Unlock()
		log.Printf("[auth] 已载入 %d 个持久化撤销会话", len(jtis))
	}
	if err := s.m.pg.PruneAuthSessions(); err != nil {
		log.Printf("[auth] 清理过期会话失败（忽略）: %v", err)
	}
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
