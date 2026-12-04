package traffic

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// egressDeny holds the platform-managed egress deny list (anti-honeypot P0
// stage 3): destinations that worker-generated requests must never reach.
// Enforcement lives in traffic.go and is fail-closed at the MITM layer —
// denied hosts are always intercepted (never transparently tunneled, even
// after an earlier MITM error marked them for passthrough) and their requests
// are answered with a local 403, never forwarded upstream.
//
// Entries come from the settings key egress_deny_hosts (see Manager), one per
// comma/space/newline:
//   - "example.com"      exact host match
//   - ".example.com"     host suffix match (any subdomain of example.com)
//   - "10.0.0.0/8"       CIDR match for literal-IP hosts
//
// The breaker signal is violation(): every blocked request fires it, throttled
// per host so a retry storm cannot flood the log or the server-side handler.
type egressDeny struct {
	mu       sync.RWMutex
	enabled  bool
	exact    map[string]struct{}
	suffixes []string
	cidrs    []netip.Prefix
	lastLog  map[string]time.Time
	onViolation func(host string)
}

func (e *egressDeny) set(enabled bool, raw string) {
	exact := map[string]struct{}{}
	var suffixes []string
	var cidrs []netip.Prefix
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';'
	}) {
		s := strings.ToLower(strings.TrimSpace(f))
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, ".") {
			suffixes = append(suffixes, s)
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				cidrs = append(cidrs, p.Masked())
			}
			continue
		}
		exact[s] = struct{}{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = enabled
	e.exact = exact
	e.suffixes = suffixes
	e.cidrs = cidrs
	if e.lastLog == nil {
		e.lastLog = map[string]time.Time{}
	}
}

// denied reports whether host is on the active deny list. A literal-IP host is
// additionally checked against CIDR entries; a name host against exact and
// suffix entries. Disabled list → always false.
func (e *egressDeny) denied(host string) bool {
	if host == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.enabled {
		return false
	}
	if _, ok := e.exact[host]; ok {
		return true
	}
	for _, s := range e.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	if len(e.cidrs) > 0 {
		if addr, err := netip.ParseAddr(host); err == nil {
			for _, p := range e.cidrs {
				if p.Contains(addr.Unmap()) {
					return true
				}
			}
		}
	}
	return false
}

// violation records one blocked request and, at most once per violationThrottle
// per host, logs it and fires the OnEgressViolation handler (the server pauses
// all running tasks — Traffic is process-wide, so a blocked request carries no
// task attribution).
const violationThrottle = 10 * time.Second

func (e *egressDeny) violation(host string) {
	e.mu.Lock()
	if e.lastLog == nil {
		e.lastLog = map[string]time.Time{}
	}
	if now := time.Now(); now.Sub(e.lastLog[host]) < violationThrottle {
		e.mu.Unlock()
		return
	}
	e.lastLog[host] = time.Now()
	cb := e.onViolation
	e.mu.Unlock()
	if cb != nil {
		cb(host)
	}
}
