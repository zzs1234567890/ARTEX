package traffic

// egress_content.go — 反 AI 蜜罐自身防护（反蜜罐二开规划 v6 §29.2/§29.3）。
//
// 两层与主机级 deny（egress.go）互补的出口防线，都跑在 MITM 层（sink.Request）：
//
//  1. 内容级密钥拦截（egressContent）：外发请求的 URL query / body 命中密钥形态
//     （复用 guard.SecretPattern，与命令层扫描同一份定义）即本地 403 并触发同一
//     条熔断链。只扫 outbound —— 平台只防自身密钥外流；目标响应（inbound）里出现
//     同形串（如 VDP 场景回放目标自己的泄漏 key）必须放行，Authorization/Cookie
//     类头也刻意不扫：把目标泄漏的 key 放进认证头回打目标是合法测试动作。
//
//  2. tarpit 抓取熔断（tarpitTracker）：同一 host 的外发请求数超过配额（默认
//     300，进程级计数、空闲窗口自动清零）后后续请求一律 403。防"无限迷宫"类
//     陷阱烧光任务预算。与内容拦截刻意不同：不触发 pauseAll —— 被困住不是被收割，
//     worker 应自行换方向；onTrip 回调由 server 落库打标（tarpit_flag）供 planner
//     在态势里看到并转向。

import (
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/guard"
)

// contentScanCap 是单次扫描的 body 上限（字节）。超出只扫前缀——迷宫页面/大
// 上传不值得为密钥形态扫描拖慢代理，超限事实记进审计日志。
const contentScanCap = 1 << 20

// rePrivateKey 捕获 PEM 私钥外发（jwt.key/config 等文件被整体外传的典型形态）。
// 不放进 guard.SecretPattern：那是命令层在用的极小清单，内容层可以宽一档。
var rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`)

type egressContent struct {
	mu      sync.RWMutex
	enabled bool
	lastLog map[string]time.Time
	// onViolation 与主机级 deny 共用同一签名：server 侧接入同一个
	// pauseAllOnEgressViolation 熔断（"宁可误停"原则，v6 §29.2）。
	onViolation func(rule string)
}

func (e *egressContent) set(enabled bool) {
	e.mu.Lock()
	e.enabled = enabled
	if e.lastLog == nil {
		e.lastLog = map[string]time.Time{}
	}
	e.mu.Unlock()
}

// scan 对一条外发请求做密钥形态扫描，返回命中的规则名（""=干净）。
// 只看 URL query + body 前缀；header 一律不扫（见文件头注释的理由）。
func (e *egressContent) scan(rawQuery string, body []byte) string {
	e.mu.RLock()
	enabled := e.enabled
	e.mu.RUnlock()
	if !enabled {
		return ""
	}
	text := rawQuery
	if len(body) > contentScanCap {
		body = body[:contentScanCap]
	}
	if len(text) > 0 && len(body) > 0 {
		text += "\n" + string(body)
	} else {
		text += string(body)
	}
	if text == "" {
		return ""
	}
	if rePrivateKey.MatchString(text) {
		return "private-key"
	}
	if guard.SecretPattern.MatchString(text) {
		return "secret-shape"
	}
	return ""
}

// violation 命中后的熔断信号，节流模式与 egressDeny.violation 一致（10s/规则）。
func (e *egressContent) violation(rule string) {
	e.mu.Lock()
	if e.lastLog == nil {
		e.lastLog = map[string]time.Time{}
	}
	if now := time.Now(); now.Sub(e.lastLog[rule]) < violationThrottle {
		e.mu.Unlock()
		return
	}
	e.lastLog[rule] = time.Now()
	cb := e.onViolation
	e.mu.Unlock()
	if cb != nil {
		cb(rule)
	}
}

// tarpitWindow 是计数器的空闲重置窗口：一个 host 超过该时长没有新请求就视为
// 新一轮访问（正常资产的间歇性巡检不该累计成"迷宫"）。
const tarpitWindow = 10 * time.Minute

type tarpitTracker struct {
	mu       sync.Mutex
	enabled  bool
	limit    int
	counts   map[string]int
	lastSeen map[string]time.Time
	lastTrip map[string]time.Time
	// onTrip 由 server 落库打标（assets.extra.tarpit_flag + 蜜罐证据），不 pause。
	onTrip func(host string)
}

func (tp *tarpitTracker) set(enabled bool, limit int) {
	if limit <= 0 {
		limit = 300
	}
	tp.mu.Lock()
	tp.enabled = enabled
	tp.limit = limit
	if tp.counts == nil {
		tp.counts = map[string]int{}
		tp.lastSeen = map[string]time.Time{}
		tp.lastTrip = map[string]time.Time{}
	}
	tp.mu.Unlock()
}

// hit 记录一次对 host 的外发请求。返回 true 表示已超配额——本次请求应被 403，
// 且（节流后）触发一次 onTrip。进程重启计数清零，可接受（v6 §29.3 已明示）。
func (tp *tarpitTracker) hit(host string) bool {
	if host == "" {
		return false
	}
	tp.mu.Lock()
	if !tp.enabled {
		tp.mu.Unlock()
		return false
	}
	if tp.counts == nil {
		tp.counts = map[string]int{}
		tp.lastSeen = map[string]time.Time{}
		tp.lastTrip = map[string]time.Time{}
	}
	now := time.Now()
	if ls, ok := tp.lastSeen[host]; ok && now.Sub(ls) > tarpitWindow {
		delete(tp.counts, host) // 空闲超窗 → 新一轮
	}
	tp.counts[host]++
	tp.lastSeen[host] = now
	blocked := tp.counts[host] > tp.limit
	trip := blocked && now.Sub(tp.lastTrip[host]) >= violationThrottle
	if trip {
		tp.lastTrip[host] = now
	}
	cb := tp.onTrip
	tp.mu.Unlock()
	if trip && cb != nil {
		cb(host)
	}
	return blocked
}
