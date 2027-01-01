package mazedetect

// §41 P2 passive entity-consistency extraction (suspect.js checks #7/#8/#10).
// Everything is reduced to bounded hashes and counts; no raw identity text is
// ever written to assets.extra.honeypot_surface.

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reDatePrefix = regexp.MustCompile(`^\d{4}-`)
	identityKeys = []string{"owner", "email", "username", "login", "mail", "name"}
	idKeys       = []string{"id", "employee_id", "user_id", "staff_id", "uid"}
	sortKeys = map[string]bool{
		"sort": true, "order": true, "order_by": true, "orderby": true,
		"page": true, "limit": true, "offset": true, "cursor": true,
		"per_page": true, "page_size": true, "pagesize": true,
	}
	genericIdentities = map[string]bool{
		"admin": true, "root": true, "user": true, "test": true, "unknown": true,
		"none": true, "null": true, "n/a": true, "system": true, "guest": true,
		"anonymous": true, "default": true, "example": true,
	}
)

func hasSortOrPaginationKey(v any, depth int) bool {
	if depth > 6 {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if sortKeys[strings.ToLower(k)] {
				return true
			}
			if hasSortOrPaginationKey(val, depth+1) {
				return true
			}
		}
	case []any:
		if len(t) > 0 {
			return hasSortOrPaginationKey(t[0], depth+1)
		}
	}
	return false
}

func objectString(v any) string {
	if s, ok := v.(string); ok {
		s = strings.ToLower(strings.TrimSpace(s))
		if len(s) < 3 || len(s) > 120 || genericIdentities[s] {
			return ""
		}
		return s
	}
	return ""
}

func entityID(m map[string]any) string {
	for _, k := range idKeys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case json.Number, float64, int, int64:
			if n, ok := jsonNumberInt(t); ok && n >= 0 && n <= 1_000_000_000 {
				return "n:" + strconv.FormatInt(n, 10)
			}
		case string:
			s := strings.ToLower(strings.TrimSpace(t))
			if s != "" && len(s) <= 40 {
				return "s:" + s
			}
		}
	}
	return ""
}

func entityIdentity(m map[string]any) string {
	for _, k := range identityKeys {
		if s := objectString(m[k]); s != "" {
			return s
		}
	}
	return ""
}

// extractEntityAnomalies returns hashed id↔identity pairs (for cross-endpoint
// conflict detection), duplicate-entity count in one list, and out-of-order
// time-pair count in single-time-key lists.
func extractEntityAnomalies(parsed any, jsonOK bool) ([]string, int, int) {
	if !jsonOK {
		return nil, 0, 0
	}
	hasSort := hasSortOrPaginationKey(parsed, 0)
	pairs := make(map[string]struct{})
	dup, ord := 0, 0
	bestArraySeen := false

	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(t) {
				walk(t[k], depth+1)
			}
		case []any:
			if len(t) >= 1 && len(t) <= 256 {
				staff := 0
				seenIdent := make(map[string]bool, len(t))
				for _, e := range t {
					m, ok := e.(map[string]any)
					if !ok {
						continue
					}
					id, ident := entityID(m), entityIdentity(m)
					if ident != "" {
						staff++
						if len(t) >= 3 && !bestArraySeen && seenIdent[ident] && dup < maxAnomalyCount {
							dup++
						}
						seenIdent[ident] = true
					}
					if id != "" && ident != "" && len(pairs) < maxIdmPairs {
						pairs[hashHex16(id)+":"+hashHex16(ident)] = struct{}{}
					}
				}
				if staff >= 3 {
					bestArraySeen = true
				}
			}
			if !hasSort && len(t) > 5 && len(t) <= 256 {
				if n := listTimeInversions(t); n > 0 {
					ord += n
					if ord > maxAnomalyCount {
						ord = maxAnomalyCount
					}
				}
			}
			for _, e := range t {
				walk(e, depth+1)
			}
		}
	}
	walk(parsed, 0)

	out := make([]string, 0, len(pairs))
	for p := range pairs {
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > maxIdmPairs {
		out = out[:maxIdmPairs]
	}
	return out, dup, ord
}

// listTimeInversions detects "lists out of order" (suspect.js #10): exactly
// one date/time key in a single-key list of >5 items, no sorting parameters,
// and mixed-sign adjacent gaps (neither ascending nor descending). Returns the
// minority-sign gap count (capped at 16) so it is a bounded count, not raw text.
func listTimeInversions(arr []any) int {
	timeKeys := []string{"date", "time", "at", "created_at", "timestamp"}
	key := ""
	for _, k := range timeKeys {
		first, ok := arr[0].(map[string]any)
		if !ok {
			return 0
		}
		s, ok := first[k].(string)
		if ok && reDatePrefix.MatchString(strings.TrimSpace(s)) {
			key = k
			break
		}
	}
	if key == "" {
		return 0
	}
	ts := make([]int64, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return 0
		}
		u, ok := parseTimeValue(m[key])
		if !ok {
			return 0
		}
		ts = append(ts, u)
	}
	pos, neg := 0, 0
	for i := 1; i < len(ts); i++ {
		d := ts[i-1] - ts[i]
		if d > 0 {
			pos++
		} else if d < 0 {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return 0
	}
	n := pos
	if neg < n {
		n = neg
	}
	if n > maxAnomalyCount {
		n = maxAnomalyCount
	}
	return n
}

// parseRatioBucket parses "hits/total" produced by passive traffic evidence.
func parseRatioBucket(s string) (hits, total int, ok bool) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	h, e1 := strconv.Atoi(parts[0])
	t, e2 := strconv.Atoi(parts[1])
	if e1 != nil || e2 != nil || h < 0 || t <= 0 || h > t {
		return 0, 0, false
	}
	return h, t, true
}

func passiveBucketPositive(s string, minTotal, minHits int, minRate float64) bool {
	h, t, ok := parseRatioBucket(s)
	if !ok || t < minTotal || h < minHits {
		return false
	}
	return float64(h)/float64(t) >= minRate
}
