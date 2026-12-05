package guard

import (
	"encoding/json"
	"regexp"
	"testing"
)

// 回归验证：DB 层 UA ask 规则的正则与代码层 hardAskRules 行为一致。
// DB 规则匹配的是原始 tool_input（含 JSON 包裹），代码层匹配 normalizeCmd 输出；
// 两层对同一组样例必须给出相同的命中结论（§29.4 双层设计的一致性保证）。
func TestDBUaSpoofPatternAlignment(t *testing.T) {
	dbCurlWget := regexp.MustCompile(`(?i)\b(curl|wget)\b[^;|&]*(\s-a\s+|\s--user-agent[= ])[^;|&]*\b(mozilla|chrome|firefox|safari)`)
	dbPython := regexp.MustCompile(`(?i)\bpython3?\b[^;|&]*user-agent[^;|&]*\b(mozilla|chrome|firefox|safari)`)
	raw := func(cmd string) string {
		b, _ := json.Marshal(map[string]any{"command": cmd})
		return string(b)
	}
	cases := []struct {
		cmd  string
		want bool
	}{
		{`curl -A "Mozilla/5.0 (Windows NT 10.0)" http://t`, true},
		{`wget --user-agent="Chrome/120" http://t`, true},
		{`python -c "headers={'User-Agent':'Mozilla/5.0'}"`, true},
		{`curl -s http://t/api/users`, false},
		{`curl -s http://t/chrome-installer.exe -o /tmp/c`, false},
		{`wget http://t`, false},
	}
	for _, c := range cases {
		input := raw(c.cmd)
		got := dbCurlWget.MatchString(input) || dbPython.MatchString(input)
		if got != c.want {
			t.Errorf("db ua rule on %q = %v, want %v", c.cmd, got, c.want)
		}
		if _, hit := hardAskUA(normalizeCmd(c.cmd)); hit != c.want {
			t.Errorf("hardAskUA(%q) = %v, want %v", c.cmd, hit, c.want)
		}
	}
}
