package agent

import (
	"crypto/rand"
	"math/big"
)

// 反蜜罐 P3-A（§41.15.5/§41.15.6）：出站 WebFetch UA 去标识化。
//
// norma v0.4.5 起 WebFetch 的 User-Agent 可配置，默认中性浏览器串。这里提供
// 「会话级随机」的选取池：每个 agent 会话在构造 Options 时解析一次 UA 并全程
// 固定。禁止每请求轮换——目标侧分析（如 Trapman diagnosis.js）把"同一会话内
// 切换客户端"当作 agent 判据，轮换等于自曝；而活站侧指纹（header 名序）根本
// 不看 UA 值，轮换毫无收益。

// browserUAPool 是常规桌面浏览器 UA（Firefox ESR / Chrome stable 量级），
// 与 norma 内置默认（web_search 同款 Firefox 串）风格一致，不带任何工具标识。
var browserUAPool = []string{
	"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
}

// RandomBrowserUA 从池中等概率随机选一个。用 crypto/rand 免种随机源。
func RandomBrowserUA() string {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(browserUAPool))))
	if err != nil || n == nil {
		return browserUAPool[0] // 概率论上不可达；兜底取固定串
	}
	return browserUAPool[n.Int64()]
}

// resolveWebFetchUA 是各 agent 结构共用的 nil 安全解析：resolver 未接线时返回
// 空串（= norma 默认中性浏览器串）。接线后每会话调用一次。
func resolveWebFetchUA(fn func() string) string {
	if fn == nil {
		return ""
	}
	return fn()
}
