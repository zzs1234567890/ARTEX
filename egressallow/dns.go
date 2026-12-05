package egressallow

import (
	"regexp"
	"strings"
)

// This file is v9-A3-3 (§36.4): DoH/DoQ endpoint deny + script DNS-tunnel
// signature detection. Both are APPLICATION-LEVEL approximations — the honest
// boundary stays as documented: system-resolver-level DNS control (against a
// real kernel tunnel) needs v9-B/C, which are roadmap items on this machine.

// doHDomains is the BUILT-IN, non-configurable blocklist of major DoH/DoQ
// endpoints (§36.4: deliberately not a setting — a misconfiguration must not
// be able to re-open this lane). A hit is denied EVEN IF the host also matches
// the allowlist: the whole point is to close the "script talks DoH to bypass
// the system resolver / MITM proxy" evasion path. Subdomains of a listed apex
// are covered by suffix matching.
var doHDomains = map[string]struct{}{
	"cloudflare-dns.com":           {},
	"dns.google":                   {},
	"dns.quad9.net":                {},
	"dns11.quad9.net":              {},
	"doh.opendns.com":              {},
	"doh.familyshield.opendns.com": {},
	"dns.adguard.com":              {},
	"dns-unchecked.adguard.com":    {},
	"doh.cleanbrowsing.org":        {},
	"doh.dns.sb":                   {},
	"doh.sb":                       {},
	"dns.surfsharkdns.com":         {},
	"freedns.controld.com":         {},
	"doh.mullvad.net":              {},
	"dns.nextdns.io":               {},
	"doh.centurylink.net":          {},
	"anycast.dns.cisco.com":        {},
	"global.dns.cisco.com":         {},
	"doh.crypto.sx":                {},
	"dns.twnic.tw":                 {},
}

// IsDoHEndpoint reports whether host is a known DoH/DoQ endpoint (apex or any
// subdomain of one). Matching requires an exact hit or a dot-prefixed suffix
// so lookalikes like notdns.google are NOT caught.
func IsDoHEndpoint(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	if _, ok := doHDomains[h]; ok {
		return true
	}
	for d := range doHDomains {
		if strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// ---------- script DNS-tunnel signatures ----------

// tunnelSigRegexp: a single DNS label of 40+ chars (base32/hex-encoded tunnel
// data is routinely smuggled into subdomain labels; 40 exceeds every legit CDN
// hash label we have seen in pentest payloads).
var tunnelSigLongLabel = regexp.MustCompile(`(?i)\b[a-z0-9_-]{40,}\.[a-z0-9.-]{2,}`)

// tunnelSigTXTLoop: dnspython / dig / nslookup TXT-query patterns — TXT records
// are the classic tunnel downlink carrier.
var (
	tunnelSigTXTdnspython = regexp.MustCompile(`(?i)dns\.resolver|import\s+dns\b`)
	tunnelSigTXTQuery     = regexp.MustCompile(`(?i)(resolve|query|lookup|nslookup|dig)\s*\([^\)]{0,80}["'\x60](TXT|dns\.)`)
	tunnelSigTXTCLI       = regexp.MustCompile(`(?i)\b(dig|nslookup)\b[^\n]{0,60}\bTXT\b`)
)

// tunnelSigResolveCall: system-resolver enumeration calls used to fan out many
// subdomains in one script (data-per-subdomain encoding).
var tunnelSigResolveCall = regexp.MustCompile(`(?i)\b(getaddrinfo|gethostbyname|gethostbyaddr|resolver\.resolve)\b`)

const (
	tunnelSigResolveMinCalls = 3 // fan-out threshold within one script
	tunnelSigMaxSigs         = 4
)

// DetectTunnelSignatures scans script source for DNS-tunneling patterns and
// returns the matched signature names (deduped). Purely heuristic — findings
// are audited as `baseline` gate hits (observe: alert only; enforce: reject).
// Signatures:
//
//	long-label       — a DNS label ≥40 chars (encoded tunnel chunk)
//	txt-loop         — dnspython import/resolver + TXT-style query call
//	txt-cli          — dig/nslookup with an explicit TXT type
//	resolve-fanout   — ≥3 resolver enumeration calls (getaddrinfo & friends)
func DetectTunnelSignatures(code string) []string {
	if code == "" {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(sig string) {
		if !seen[sig] && len(out) < tunnelSigMaxSigs {
			seen[sig] = true
			out = append(out, sig)
		}
	}
	if tunnelSigLongLabel.MatchString(code) {
		add("long-label")
	}
	if tunnelSigTXTdnspython.MatchString(code) && (tunnelSigTXTQuery.MatchString(code) || tunnelSigTXTCLI.MatchString(code)) {
		add("txt-loop")
	} else if tunnelSigTXTCLI.MatchString(code) {
		add("txt-cli")
	}
	if calls := tunnelSigResolveCall.FindAllString(code, -1); len(calls) >= tunnelSigResolveMinCalls {
		add("resolve-fanout")
	}
	return out
}
