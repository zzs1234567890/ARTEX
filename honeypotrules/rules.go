// Package honeypotrules embeds the wpsec/ARTEX-Pro community honeypot
// egress rule set (§37.3 quick win #2, plan 反蜜罐二开规划 v2) as a built-in
// deny-over-allowlist layer of the v9 egress gate.
//
// Data provenance: honeypotrules/rules.json is copied verbatim from
// github.com/wpsec/ARTEX-Pro (152 rules). One rule is excluded at load time —
// "h21_cnrstar_domain_url_21" (github.com) — because github.com is a legal
// tool source in this deployment (plan §37.3: "导入前过滤与工具源白名单冲突条目").
// Every hit reason therefore carries the original rule id and reason so audit
// rows are traceable back to the Pro dataset.
//
// Rule semantics (mirrors Pro honeypotrules/rules.go):
//   - type 4: plain domain; matched against the URL hostname with subdomain
//     suffix semantics (host == domain or host ends "."+domain).
//   - type 3: honeypot resource fingerprints (regex over the FULL URL).
//   - type 5: regex over the FULL URL (stat-domain domains + URL keywords).
//
// Honest boundary: host-level callers (v9 gate) can only fire rules whose
// pattern can match "https://host/" — resource/keyword patterns stay dormant
// there. Full-URL callers (http tool, gateURL) get the complete rule set.
package honeypotrules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Rule exposes only the stable classifier fields needed by enforcement and audit.
type Rule struct {
	ID     string
	Type   int
	Reason string
}

type ruleDefinition struct {
	ID      string `json:"id"`
	Type    int    `json:"type"`
	Reason  string `json:"reason"`
	Pattern string `json:"pattern"`
	Flags   string `json:"flags"`
}

type compiledRule struct {
	Rule
	domain string
	urlRE  *regexp.Regexp
}

//go:embed rules.json
var rulesJSON []byte

var (
	compiledRules []compiledRule
	rulesByID     map[string]Rule
	totalDefs     int
)

// excludedRules are Pro rules that collide with this deployment's legal tool
// sources (plan §37.3 filter step). Keep the reason next to the id.
var excludedRules = map[string]string{
	"h21_cnrstar_domain_url_21": "github.com 是本部署的合法工具源（git clone / go get 依赖），不能被蜜罐规则误伤",
}

func init() {
	var definitions []ruleDefinition
	if err := json.Unmarshal(rulesJSON, &definitions); err != nil {
		panic(fmt.Errorf("decode honeypot egress rules: %w", err))
	}
	totalDefs = len(definitions)
	compiledRules = make([]compiledRule, 0, len(definitions))
	rulesByID = make(map[string]Rule)
	for _, definition := range definitions {
		if definition.ID == "" || definition.Reason == "" || (definition.Type != 3 && definition.Type != 4 && definition.Type != 5) {
			panic("invalid honeypot egress rule definition")
		}
		if _, excluded := excludedRules[definition.ID]; excluded {
			continue
		}
		compiled := compiledRule{Rule: Rule{ID: definition.ID, Type: definition.Type, Reason: definition.Reason}}
		if definition.Type == 4 {
			compiled.domain = strings.ToLower(strings.ReplaceAll(definition.Pattern, `\`, ""))
			if !validRuleDomain(compiled.domain) {
				panic("invalid honeypot egress domain rule: " + definition.ID)
			}
		} else {
			pattern := strings.ReplaceAll(definition.Pattern, `\-`, "-")
			pattern = strings.ReplaceAll(pattern, `\=`, "=")
			pattern = strings.ReplaceAll(pattern, `\/`, "/")
			if definition.Flags != "" {
				pattern = "(?" + definition.Flags + ")" + pattern
			}
			compiled.urlRE = regexp.MustCompile(pattern)
		}
		compiledRules = append(compiledRules, compiled)
		rulesByID[definition.ID] = compiled.Rule
	}
}

func validRuleDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

// Lookup returns the canonical rule description for a stable rule identifier.
func Lookup(id string) (Rule, bool) {
	rule, ok := rulesByID[id]
	return rule, ok
}

// Stats reports the dataset size and the effective (post-filter) rule count.
func Stats() (total, active int) { return totalDefs, len(compiledRules) }

// MatchURL applies the full rule set to a complete HTTP URL. First hit wins
// (same as Pro), so rule order in rules.json is load-bearing.
func MatchURL(rawURL string) (Rule, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return Rule{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	for _, rule := range compiledRules {
		if rule.domain != "" {
			if hostMatchesDomain(host, rule.domain) {
				return rule.Rule, true
			}
			continue
		}
		if rule.urlRE.MatchString(rawURL) {
			return rule.Rule, true
		}
	}
	return Rule{}, false
}

// MatchHost checks rules visible before a request URL is available, such as
// CONNECT and SOCKS. Mirrors Pro: the host is wrapped into a synthetic
// https://host/ URL so domain rules and host-shaped regexes both apply.
func MatchHost(host string) (Rule, bool) {
	host = strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	if host == "" {
		return Rule{}, false
	}
	authority := host
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	return MatchURL((&url.URL{Scheme: "https", Host: authority, Path: "/"}).String())
}

func hostMatchesDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}
