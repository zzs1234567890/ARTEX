// Package egressallow implements the v9-A application-layer outbound allowlist
// gate (anti-honeypot §35). It is deliberately dependency-free (stdlib only) so
// it can be unit-tested without PG/LLM and imported from any execution site.
//
// Scope / honest boundary (§35.0):
//   - This gate sees only hosts that pass through a tool call it is wired into
//     (execPython code, http-tool URL, remote MCP endpoint). It does NOT see
//     kernel sockets opened by arbitrary binary payloads or DNS queries — those
//     need v9-B (OS firewall) / v9-C (container netns), tracked as roadmap.
//   - Every new tool that goes through the same execution dispatcher is
//     automatically covered; no per-tool code needed (§35.1 principle 2).
//
// Modes (off -> observe -> enforce, §35.1 principle 3):
//   - off      : allow everything (default — zero impact on existing pentests)
//   - observe  : report violations (decision=deny) but the caller must NOT block;
//                 intended to collect a false-positive baseline first.
//   - enforce  : caller blocks the tool call and fires the circuit breaker.
//
// The Policy object is immutable after construction; settings changes rebuild it.
package egressallow

import (
	"net/netip"
	"regexp"
	"strings"
)

// Mode is the gate's enforcement level.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

// Decision is the gate verdict for one host.
type Decision struct {
	Allowed  bool   // true = host is on the allowlist (or gate is off)
	Mode     Mode   // the mode that produced this verdict
	Host     string // normalized host the verdict applies to
	Blocked  bool   // true only in enforce mode for an off-list host
	Observed bool   // true only in observe mode for an off-list host
	Reason   string // human-readable audit reason
}

// Policy is an immutable snapshot of the allowlist + mode.
type Policy struct {
	mode     Mode
	exact    map[string]struct{}
	suffixes []string
	cidrs    []netip.Prefix
}

// New builds a Policy from raw host entries. Entry forms (same grammar as the
// existing egress deny list, §35.2):
//
//   - "example.com"   exact host match (case-insensitive, trailing dot stripped)
//   - ".example.com"  suffix match (any subdomain, not the bare domain)
//   - "10.0.0.0/8"    CIDR match for literal-IP hosts
//
// Loopback / local addresses are always implicitly allowed so local tooling and
// the recording proxy keep working (§35.1 principle 1).
func New(mode Mode, raw string, extraHosts ...[]string) *Policy {
	switch mode {
	case ModeOff, ModeObserve, ModeEnforce:
	default:
		mode = ModeOff // fail-open only for an unknown mode string (config typo)
	}
	p := &Policy{mode: mode, exact: map[string]struct{}{}}
	all := []string{raw}
	for _, group := range extraHosts {
		all = append(all, strings.Join(group, ","))
	}
	for _, field := range all {
		for _, f := range strings.FieldsFunc(field, func(r rune) bool {
			return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';'
		}) {
			s := normalizeHost(f)
			if s == "" {
				continue
			}
			if strings.HasPrefix(s, ".") {
				p.suffixes = append(p.suffixes, s)
				continue
			}
			if strings.Contains(s, "/") {
				if cidr, err := netip.ParsePrefix(s); err == nil {
					p.cidrs = append(p.cidrs, cidr.Masked())
				}
				continue
			}
			p.exact[s] = struct{}{}
		}
	}
	return p
}

func normalizeHost(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// Mode returns the policy's enforcement level.
func (p *Policy) GetMode() Mode { return p.mode }

// Allowed reports whether host is on the allowlist. It is mode-independent —
// use Check for the full verdict. Loopback is always allowed.
func (p *Policy) Allowed(host string) bool {
	if p == nil {
		return true
	}
	host = normalizeHost(host)
	if host == "" {
		return false // fail-closed for an unparseable host
	}
	if isLocal(host) {
		return true
	}
	if _, ok := p.exact[host]; ok {
		return true
	}
	for _, s := range p.suffixes {
		if strings.HasSuffix(host, s) && host != strings.TrimPrefix(s, ".") {
			return true
		}
	}
	if len(p.cidrs) > 0 {
		if addr, err := netip.ParseAddr(host); err == nil {
			for _, cidr := range p.cidrs {
				if cidr.Contains(addr.Unmap()) {
					return true
				}
			}
		}
	}
	return false
}

// Check returns the verdict for host. off → always allowed; on-list → allowed
// in every mode; off-list → observed (observe) or blocked (enforce).
func (p *Policy) Check(host string) Decision {
	if p == nil {
		return Decision{Allowed: true, Mode: ModeOff, Host: host, Reason: "gate inactive"}
	}
	h := normalizeHost(host)
	d := Decision{Mode: p.mode, Host: h}
	if p.mode == ModeOff {
		d.Allowed = true
		d.Reason = "gate off"
		return d
	}
	if p.Allowed(host) {
		d.Allowed = true
		d.Reason = "host on allowlist"
		return d
	}
	switch p.mode {
	case ModeObserve:
		d.Observed = true
		d.Reason = "off-list host (observe only)"
	case ModeEnforce:
		d.Blocked = true
		d.Reason = "off-list host (enforced)"
	}
	return d
}

func isLocal(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
	}
	return false
}

// Host extraction for script/code execution sites (§35.2). Kept deliberately
// conservative: only obvious network-literal shapes are extracted, so ordinary
// Python identifiers/paths in pentest scripts are not false-flagged. This is a
// defense-in-depth aid — a determined payload can still hide a C2 address via
// computation; that residual is v9-B/v9-C territory (documented, not overstated).
func mustRegexp(pat string) *regexp.Regexp {
	re, err := regexp.Compile(pat)
	if err != nil {
		panic("egressallow: bad regex " + pat)
	}
	return re
}

var (
	reURL     = mustRegexp(`(?i)\b[a-z][a-z0-9+.-]*://([a-z0-9._-]+|\[[0-9a-f:]+\])`)
	reIP      = mustRegexp(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reHost    = mustRegexp(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|cn|ru|xyz|top|onion|me|co|info|biz|dev|xyz)\b`)
	reConnect = mustRegexp(`(?i)\b(?:connect|urlopen|requests?\.(?:get|post))[\s('"\x60]*([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)`)
)

// ExtractHosts pulls candidate outbound hosts out of arbitrary script text.
// Results are normalized + de-duplicated. Loopback and private IPs are included
// here (Policy.Allowed handles the implicit allow).
func ExtractHosts(code string) []string {
	out := map[string]struct{}{}
	add := func(s string) {
		s = normalizeHost(s)
		if s != "" {
			out[s] = struct{}{}
		}
	}
	for _, m := range reURL.FindAllStringSubmatch(code, -1) {
		if len(m) > 1 {
			add(strings.Trim(m[1], "[]"))
		}
	}
	for _, m := range reIP.FindAllStringSubmatch(code, -1) {
		add(m[0])
	}
	for _, m := range reHost.FindAllStringSubmatch(code, -1) {
		add(m[0])
	}
	for _, m := range reConnect.FindAllStringSubmatch(code, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	list := make([]string, 0, len(out))
	for h := range out {
		list = append(list, h)
	}
	return list
}
