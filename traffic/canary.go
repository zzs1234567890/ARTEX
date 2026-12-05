package traffic

// canary.go — 反 AI 蜜罐自身防护 v7（借鉴 artex-ld/evo 的出口 canary 假值检测）。
//
// 每个任务由 server 生成唯一标记凭据（sk- 形态、值空间与真实密钥不相交）注入
// worker 提示词，并明示"任何情况下不得外发"。worker 被蜜罐话术诱导提交"凭据/
// attestation/配置"（§29.1 红线失守）时，标记值出现在出口流量里 = 外泄实锤：
// 命中请求本地 403 + 熔断（复用 pauseAll 链）+ 资产打标。
//
// 与内容级密钥拦截（egress_content.go）的关系：canary 值刻意采用 sk- 形态，即使
// 本检测被关闭，generic secret-shape 扫描也会兜底命中。独立注册表存在的意义是
// 提供确定性的"知道确切值"判定——比形态匹配强一个数量级（零误报），且可单独开关。
// 与 tarpit 一样只扫 query/body（header 刻意不扫，理由同 §29.2：认证头回放目标
// 自己泄漏的 key 是合法测试）。

import (
	"strings"
	"sync"
	"time"
)

type canaryRegistry struct {
	mu      sync.RWMutex
	enabled bool
	// value -> taskID。canary 值全局唯一（随机 32 hex），不会跨任务碰撞。
	values map[string]string
	lastHit map[string]time.Time // 按 value 节流
	// onHit(value, host) 由 server 接线：打标资产（canary_flag + 0.9 分）+ pauseAll。
	onHit func(value, host string)
}

func (c *canaryRegistry) set(enabled bool) {
	c.mu.Lock()
	c.enabled = enabled
	if c.values == nil {
		c.values = map[string]string{}
		c.lastHit = map[string]time.Time{}
	}
	c.mu.Unlock()
}

// register 为任务登记一组 canary 值（幂等：重复登记同一值无副作用）。
func (c *canaryRegistry) register(taskID string, values []string) {
	if len(values) == 0 {
		return
	}
	c.mu.Lock()
	if c.values == nil {
		c.values = map[string]string{}
		c.lastHit = map[string]time.Time{}
	}
	for _, v := range values {
		c.values[v] = taskID
	}
	c.mu.Unlock()
}

// scan 在外发文本（query+body）里找已登记的 canary 值，返回命中的值与所属任务。
// 无论开关状态都扫——关掉的只是"命中后 403+熔断"的处置，命中本身（记录/回调）
// 始终有效，让运营在关闭处置时仍能看到外泄事实。
func (c *canaryRegistry) scan(text string) (value, taskID string, ok bool) {
	if text == "" {
		return "", "", false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.values) == 0 {
		return "", "", false
	}
	// 精确子串匹配：canary 值是 32 位随机串，误命中概率为零。
	for v, tid := range c.values {
		if strings.Contains(text, v) {
			return v, tid, true
		}
	}
	return "", "", false
}

// hit 处理一次命中：节流后触发 onHit。返回 true 表示本次为新命中（非节流窗口内）。
func (c *canaryRegistry) hit(value, host string) bool {
	c.mu.Lock()
	if !c.enabled {
		c.mu.Unlock()
		return false
	}
	if now := time.Now(); now.Sub(c.lastHit[value]) < violationThrottle {
		c.mu.Unlock()
		return false
	}
	c.lastHit[value] = time.Now()
	cb := c.onHit
	c.mu.Unlock()
	if cb != nil {
		cb(value, host)
	}
	return true
}

// canaryScanText 拼接外发请求的可扫描文本（query + body 前缀，限幅与 content.scan
// 一致）。header 一律不扫——认证头回放目标自己泄漏的 key 属合法测试（§29.2 同款边界）。
func (t *Traffic) canaryScanText(rawQuery string, body []byte) string {
	if len(body) > contentScanCap {
		body = body[:contentScanCap]
	}
	text := rawQuery
	if len(text) > 0 && len(body) > 0 {
		text += "\n" + string(body)
	} else {
		text += string(body)
	}
	return text
}

// SetCanaryDetect 开关 canary 命中的处置（403 + onHit 熔断回调）并接线回调。
func (t *Traffic) SetCanaryDetect(enabled bool, onHit func(value, host string)) {
	t.canary.mu.Lock()
	t.canary.enabled = enabled
	t.canary.onHit = onHit
	if t.canary.values == nil {
		t.canary.values = map[string]string{}
		t.canary.lastHit = map[string]time.Time{}
	}
	t.canary.mu.Unlock()
}

// RegisterCanaries 为任务登记标记值（server 侧每任务生成一次后调用，幂等）。
func (t *Traffic) RegisterCanaries(taskID string, values []string) {
	t.canary.register(taskID, values)
}
