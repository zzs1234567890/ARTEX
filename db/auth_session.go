package db

import "time"

// §38.2（v11）：JWT 会话登记 + 持久化撤销。
//
// 解决 v8-G 的已知边界：撤销集只在内存，服务重启后改密前签发的旧 token 会
// 复活（release notes 记录）。设计：
//   - 登录时把 (jti, subject, expires_at) 落库（TrackAuthSession）；
//   - 改密撤销时按 subject 批量标记 revoked 并返回本次新撤销的 jti，调用方
//     同步进内存集合（RevokeAuthSessions）——重启前签到表里的会话也能被撤；
//   - 启动时把未过期的 revoked jti 载回内存（ListRevokedAuthSessions），
//     requireAuth 的热路径仍然只查内存，零额外 DB 开销。
// 过期行由 PruneAuthSessions 在启动时顺手清理，失败不致命。

// TrackAuthSession 登记一个新签发的会话（best-effort：失败只影响跨重启撤销）。
func (d *DB) TrackAuthSession(jti, subject string, expiresAt time.Time) error {
	_, err := d.Exec(`INSERT INTO auth_sessions(jti, subject, expires_at)
		VALUES ($1, $2, $3) ON CONFLICT (jti) DO NOTHING`, jti, subject, expiresAt)
	return err
}

// RevokeAuthSessions 撤销 subject 的全部未过期会话，返回本次新标记 revoked 的 jti。
func (d *DB) RevokeAuthSessions(subject string) ([]string, error) {
	rows, err := d.Query(`UPDATE auth_sessions SET revoked=true, revoked_at=now()
		WHERE subject=$1 AND NOT revoked AND expires_at > now() RETURNING jti`, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var jti string
		if err := rows.Scan(&jti); err != nil {
			return nil, err
		}
		out = append(out, jti)
	}
	return out, rows.Err()
}

// ListRevokedAuthSessions 返回仍未过期的已撤销 jti（启动时载入内存）。
func (d *DB) ListRevokedAuthSessions() ([]string, error) {
	rows, err := d.Query(`SELECT jti FROM auth_sessions WHERE revoked AND expires_at > now()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var jti string
		if err := rows.Scan(&jti); err != nil {
			return nil, err
		}
		out = append(out, jti)
	}
	return out, rows.Err()
}

// PruneAuthSessions 清理已过期的会话行（启动时顺手做一次，失败不致命）。
func (d *DB) PruneAuthSessions() error {
	_, err := d.Exec(`DELETE FROM auth_sessions WHERE expires_at < now()`)
	return err
}
