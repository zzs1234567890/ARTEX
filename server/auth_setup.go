package server

// auth_setup.go — CVE-2026-140422 修复移植（反蜜罐规划 §33.4）。
//
// 上游 GHSA-q4j5-2wwq-gmq5（9.2）：首启密码初始化接口无任何鉴权——暴露面可达
// 的未初始化实例可被任何人接管管理员账号。本文件补两道防线（0.5.1 修复形态）：
//
//  1. setup token：密码未初始化时，启动即生成一次性令牌写入程序目录
//     setup-token（0600），/api/auth/init 必须携带它才能设置密码；初始化成功
//     后令牌文件即刻删除。只有能读到该文件的主机使用者才能接管首启实例。
//  2. 登录限速：进程内按源 IP 记失败（15 分钟窗口 10 次），超限 429——防
//     authLogin 无限速爆破。重启清零可接受（爆破窗口远大于进程寿命无意义）。

import (
	"crypto/rand"
	"crypto/subtle"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const setupTokenFilename = "setup-token"

const (
	loginFailWindow = 15 * time.Minute
	loginFailMax    = 10
)

// genSetupToken 生成 24 字符 URL 安全令牌（字母表与 keyChars 一致）。
func genSetupToken() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	buf := make([]byte, 24)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		buf[i] = alphabet[n.Int64()]
	}
	return string(buf), nil
}

// ensureSetupToken 在密码未初始化时载入或创建 setup token 文件。仅启动时调用
// 一次：初始化成功后文件被删除，之后的重启不会再进入未初始化分支。
func (s *Server) ensureSetupToken(keyDir string) {
	if s.m.pg == nil {
		return
	}
	hash, _, err := s.m.pg.GetSetting(authPassKey)
	if err != nil {
		log.Printf("[auth] setup token 检查跳过（数据源不可用: %v）；未初始化实例的 init 接口在数据源恢复前同样会 503", err)
		return
	}
	if hash != "" {
		return // 已初始化：无需 setup token（接管路径本就关闭）
	}
	path := filepath.Join(keyDir, setupTokenFilename)
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 16 {
		s.setupToken = strings.TrimSpace(string(data))
		s.setupTokenPath = path
		log.Printf("[auth] 未初始化实例复用已有 setup token：%s", path)
		return
	}
	tok, err := genSetupToken()
	if err != nil {
		log.Printf("[auth] setup token 生成失败（%v）；未初始化实例的 init 接口保持 503 语义拒绝", err)
		return
	}
	if err := os.WriteFile(path, []byte(tok), 0o600); err != nil {
		log.Printf("[auth] setup token 写入 %s 失败（%v）", path, err)
		return
	}
	s.setupToken = tok
	s.setupTokenPath = path
	log.Printf("[security] 未初始化实例已生成 setup token：%s（0600）——首启设置密码必须携带它，防止公网接管（CVE-2026-140422 形态）", path)
}

// requireSetupToken 校验 init 请求携带的 setup token。返回 false 时已写响应。
func (s *Server) requireSetupToken(w http.ResponseWriter, provided string) bool {
	if s.setupToken == "" {
		return true // 已初始化或无 token 可发——init 的"仅首次"约束由密码非空检查兜底
	}
	if provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(s.setupToken)) == 1 {
		return true
	}
	writeErr(w, 403, "setup token 缺失或无效：读取程序目录下 "+setupTokenFilename+" 文件中的值并在请求 setup_token 字段提供")
	return false
}

// consumeSetupToken 初始化成功后销毁 token：删文件 + 清内存副本。
func (s *Server) consumeSetupToken() {
	if s.setupTokenPath != "" {
		if err := os.Remove(s.setupTokenPath); err != nil && !os.IsNotExist(err) {
			log.Printf("[auth] setup token 文件删除失败: %v", err)
		}
	}
	s.setupToken = ""
	s.setupTokenPath = ""
}

// loginLimiter 是进程内按源 IP 的登录失败限速器（滑动窗口）。
type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{fails: map[string][]time.Time{}}
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return strings.SplitN(r.RemoteAddr, ":", 2)[0]
}

// blocked 报告该 IP 是否已超失败窗口上限（超限即拒绝，429）。
func (l *loginLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	keep := l.fails[ip][:0]
	for _, t := range l.fails[ip] {
		if now.Sub(t) < loginFailWindow {
			keep = append(keep, t)
		}
	}
	l.fails[ip] = keep
	return len(keep) >= loginFailMax
}

func (l *loginLimiter) recordFailure(ip string) {
	l.mu.Lock()
	l.fails[ip] = append(l.fails[ip], time.Now())
	l.mu.Unlock()
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.fails, ip)
	l.mu.Unlock()
}
