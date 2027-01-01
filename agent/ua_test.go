package agent

import (
	"strings"
	"testing"
)

// P3-A 去标识化（§41.15.5/§41.15.6）：会话级 UA 选取与 worker 纪律提示。
func TestRandomBrowserUAInPool(t *testing.T) {
	for i := 0; i < 50; i++ {
		ua := RandomBrowserUA()
		found := false
		for _, p := range browserUAPool {
			if ua == p {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("RandomBrowserUA returned %q which is not in the pool", ua)
		}
		if strings.Contains(strings.ToLower(ua), "norma") || strings.Contains(strings.ToLower(ua), "artex") ||
			strings.Contains(strings.ToLower(ua), "go-http-client") {
			t.Fatalf("pool UA self-identifies: %q", ua)
		}
	}
	// 池内应有多样性（多平台/多浏览器），否则"随机"名存实亡。
	distinct := map[string]bool{}
	for _, p := range browserUAPool {
		distinct[p] = true
	}
	if len(distinct) < 4 {
		t.Fatalf("UA pool too small: %d distinct", len(distinct))
	}
}

func TestResolveWebFetchUA(t *testing.T) {
	if got := resolveWebFetchUA(nil); got != "" {
		t.Fatalf("nil resolver = %q, want empty (norma default)", got)
	}
	if got := resolveWebFetchUA(func() string { return "SessUA/1" }); got != "SessUA/1" {
		t.Fatalf("resolver result = %q", got)
	}
}

// Worker 迷宫纪律提示必须包含出站 UA 一致性纪律（A2）。
func TestTargetHoneypotWorkerGuidanceUADiscipline(t *testing.T) {
	for _, kw := range []string{"出站身份纪律", "User-Agent", "-A", "切换客户端"} {
		if !strings.Contains(targetHoneypotWorkerGuidance, kw) {
			t.Fatalf("worker guidance missing UA discipline keyword %q", kw)
		}
	}
}
