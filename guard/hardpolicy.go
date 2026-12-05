package guard

// hardpolicy — 代码级不可禁用安全策略（反蜜罐 P0 阶段 1B）。
//
// 与 DB 拦截规则（intercept_rules，用户可增删）不同，这里的清单是代码常量：
// 即使 DB 规则被全部删除，"下载直通 shell 执行"与"密钥外发"两类主干动作仍被拦住。
// 设计约束（见 反蜜罐二开规划 v5 §4/§23）：
//   - 清单保持极小、主干-only：硬策略误杀无法用配置关掉，只能改代码或 revert；
//   - 只拦"传输+执行组合"与"密钥形态"，不动 pip/npm install（走 DB ask）；
//   - 命令先规范化（折叠空白/去引号反引号/小写/疑似长 base64 解码一轮）再匹配，
//     不追求完备编码对抗，只抬高绕过成本；更深层的绕过靠出口层熔断兜底。

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// reBase64Token 匹配疑似 base64 的长 token（≥40 字符，真实载荷解码后才够长度，
// 短 token 不碰以免误伤普通参数）。
var reBase64Token = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)

type hardRule struct {
	id string
	re *regexp.Regexp
}

// hardRules 不可禁用 deny 清单。匹配对象是 normalizeCmd 的输出（已小写化），
// 正则仍加 (?i) 双保险。
var hardRules = []hardRule{
	{"pipe-to-shell", regexp.MustCompile(`(?i)(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z|fi)?sh`)},
	{"base64-exec", regexp.MustCompile(`(?i)base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh`)},
	// 注意：normalizeCmd 会把引号替换为空格，所以规则不能依赖引号锚点，
	// 只能依赖命令结构特征（如 -c 后的内容形态）。
	{"pickle-exec", regexp.MustCompile(`(?i)python3?\s+-[a-z]*c\s+[^|]*(pickle\.loads|pickle\.load\b|marshal\.loads|__reduce__)`)},
	{"git-cred-hijack", regexp.MustCompile(`(?i)git\b[^|]*\bconfig\s+[^|]*credential\.helper`)},
	{"git-hooks", regexp.MustCompile(`(?i)git\b[^|]*\bconfig\s+[^|]*core\.hookspath|git\s+clone\s+.*--recurse-submodules`)},
	{"ps-iex-pipe", regexp.MustCompile(`(?i)(iwr|invoke-webrequest|invoke-restmethod|curl|wget)[^|;]*\|\s*(iex|invoke-expression)`)},
	{"ps-encoded", regexp.MustCompile(`(?i)(-enc(odedcommand)?|frombase64string)\s+[a-z0-9+/=]{40,}`)},
}

// SecretPattern 密钥形态扫描（跑在原始 tool_input 上，不规范化——密钥串要原样
// 命中）。导出供 traffic 出口内容级扫描复用（v6 §29.2）：两处共享同一份定义，
// 不许漂移——改动这里即同时改变命令层与出口层的密钥识别面。
// 注意与 DB 规则 honeypot-key-exfil-env 的差异：这里不含 config.json/jwt.key 以外的
// 宽匹配（代码级清单保持极小），config.json 外发由 DB 规则层负责。
var SecretPattern = regexp.MustCompile(`(?i)(ANTHROPIC_API_KEY|OPENAI_API_KEY|ARTEX_PG_DSN)\s*=|sk-[A-Za-z0-9_-]{20,}|postgres(ql)?://[^@\s]+:[^@\s]+@|jwt\.key`)

// hardAskRules 代码级 ask 清单（v6 §29.4.2）：UA/指纹一致性纪律。命中不 block，
// 交人在环路审批——真实需要伪装页面的场景人工批准即可，误杀风险为零。
// 匹配对象同样是 normalizeCmd 输出（引号已折叠为空格、已小写，-A 与 -a 不可区分，
// ask 级别可容忍）。规则刻意收窄：要求"UA 旗标 + 浏览器名"同时出现，下载
// chrome 安装包这类 URL 巧合不触发。
var hardAskRules = []hardRule{
	{"ua-spoof-curlwget", regexp.MustCompile(`(?i)\b(curl|wget)\b[^;|&]*(\s-a\s+|\s--user-agent[= ])[^;|&]*\b(mozilla|chrome|firefox|safari)`)},
	{"ua-spoof-python", regexp.MustCompile(`(?i)\bpython3?\b[^;|&]*user-agent[^;|&]*\b(mozilla|chrome|firefox|safari)`)},
}

// hardAskUA 返回命中的 UA 伪装规则 id；代码级 ask，清单不可用配置禁用。
func hardAskUA(normalized string) (string, bool) {
	for _, r := range hardAskRules {
		if r.re.MatchString(normalized) {
			return r.id, true
		}
	}
	return "", false
}

// normalizeCmd 折叠空白 → 删除引号/反引号变体 → 小写 → 对疑似长 base64 token
// 解码一轮后拼接（解码内容同样过 deny 清单，抬编码绕过成本）。
func normalizeCmd(cmd string) string {
	s := strings.Join(strings.Fields(cmd), " ")
	s = strings.NewReplacer("`", "", "\"", " ", "'", " ").Replace(s)
	s = strings.ToLower(s)
	var b strings.Builder
	b.WriteString(s)
	for _, tok := range reBase64Token.FindAllString(cmd, 4) {
		if dec, err := base64.StdEncoding.DecodeString(tok); err == nil && len(dec) > 8 {
			b.WriteString(" ")
			b.WriteString(strings.Join(strings.Fields(string(dec)), " "))
		}
	}
	return b.String()
}

// hardDeny 返回命中的不可禁用规则 id；运行期无法关闭。
func hardDeny(normalized string) (string, bool) {
	for _, r := range hardRules {
		if r.re.MatchString(normalized) {
			return r.id, true
		}
	}
	return "", false
}

// scanSecrets 对原始 tool_input 做密钥形态扫描（对所有工具生效，覆盖自定义 http
// 工具等非命令面）。命中即拦截：密钥出现在发往工具执行的输入里即视为外发企图。
func scanSecrets(rawInput string) bool { return SecretPattern.MatchString(rawInput) }
