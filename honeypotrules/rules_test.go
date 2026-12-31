package honeypotrules

import "testing"

// 源数据 152 条，剔除 1 条工具源冲突（github.com）后应全部编译成功。
func TestRuleSetCompilesWithFilter(t *testing.T) {
	total, active := Stats()
	if total != 152 {
		t.Fatalf("source dataset = %d, want 152", total)
	}
	if active != 151 {
		t.Fatalf("active rules = %d, want 151 (152 - 1 excluded)", active)
	}
	if _, ok := Lookup("h21_cnrstar_domain_url_21"); ok {
		t.Fatal("excluded github.com rule must not be lookupable")
	}
	if _, ok := Lookup("h1_cnrstar_domain_url_1"); !ok {
		t.Fatal("first Pro rule missing from lookup")
	}
}

// type 4 域名规则：精确 + 子域命中；后缀边界不误伤。
func TestMatchHostType4Domain(t *testing.T) {
	r, ok := MatchHost("itpub.net")
	if !ok || r.ID != "h1_cnrstar_domain_url_1" {
		t.Fatalf("itpub.net hit = %v/%v, want h1", ok, r.ID)
	}
	r, ok = MatchHost("www.itpub.net")
	if !ok || r.ID != "h1_cnrstar_domain_url_1" {
		t.Fatalf("sub.itpub.net must inherit the domain rule, got %v/%v", ok, r.ID)
	}
	// 后缀边界：evil-itpub.net / itpub.net.evil.com 都不得命中
	if _, ok := MatchHost("evil-itpub.net"); ok {
		t.Fatal("evil-itpub.net must NOT match (suffix boundary)")
	}
	if _, ok := MatchHost("itpub.net.evil.com"); ok {
		t.Fatal("itpub.net.evil.com must NOT match (suffix boundary)")
	}
}

// type 3 资源指纹是 URL 级的：裸 host 不命中，完整 URL 才命中。
func TestMatchURLType3ResourceFingerprint(t *testing.T) {
	if _, ok := MatchHost("hfish.example.com"); ok {
		t.Fatal("bare host must not fire the w-logo-blue.png resource rule")
	}
	r, ok := MatchURL("https://hfish.example.com/wp-includes/images/w-logo-blue.png?ver=1")
	if !ok {
		t.Fatal("full URL with HFish fingerprint resource must match")
	}
	if r.Type != 3 {
		t.Fatalf("rule type = %d, want 3", r.Type)
	}
}

// type 5 正则域名在 host 级即可命中（Pro 的 MatchHost 语义）。
func TestMatchHostType5StatDomain(t *testing.T) {
	r, ok := MatchHost("hm.baidu.com")
	if !ok {
		t.Fatal("hm.baidu.com (type 5 stat domain) must match at host level")
	}
	if r.ID != "h91_monyer_websitestatistical_10" {
		t.Fatalf("rule id = %s, want h91", r.ID)
	}
}

// 工具源安全网：除已剔除的 github.com 外，常见工具源 host 必须零命中。
// 这条测试是 §37.3「导入前过滤」的回归护栏——将来 rules.json 更新时，
// 若新增规则撞上工具源，这里会先炸。
func TestNoToolSourceCollisions(t *testing.T) {
	toolSources := []string{
		"github.com", "api.github.com", "objects.githubusercontent.com",
		"raw.githubusercontent.com", "codeload.github.com",
		"pypi.org", "files.pythonhosted.org", "pypi.tuna.tsinghua.edu.cn",
		"registry.npmjs.org", "registry.npmmirror.com",
		"goproxy.cn", "goproxy.io", "proxy.golang.org", "sum.golang.org",
		"mirrors.aliyun.com", "mirrors.tuna.tsinghua.edu.cn",
		"registry.hub.docker.com", "docker.io", "ghcr.io",
	}
	for _, h := range toolSources {
		if r, ok := MatchHost(h); ok {
			t.Errorf("tool source %q hit by %s (%s) — tool sources must never be denied", h, r.ID, r.Reason)
		}
	}
}

// host 归一化：大小写、尾点、IPv6 方括号。
func TestMatchHostNormalization(t *testing.T) {
	if _, ok := MatchHost("ITPUB.NET."); !ok {
		t.Fatal("uppercase + trailing dot must still match")
	}
	if _, ok := MatchHost(""); ok {
		t.Fatal("empty host must not match")
	}
}
