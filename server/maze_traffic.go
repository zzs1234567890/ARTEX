package server

// §41 P2 passive traffic evidence bridge (maze_traffic_evidence, default off).
// Reads only the existing recording-proxy SQLite index for hosts authorized by
// this task's assets (assets.task_ids ∪ task_asset_links, already filtered by
// db.ListMazeEndpoints). Never opens a network connection and never writes
// back to assets.extra.honeypot_surface.

import (
	"log"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/mazedetect"
)

const (
	mazeTrafficMaxHosts      = 256
	mazeTrafficMaxExchanges  = 20000
	mazeTrafficMaxBodySample = 4096
)

// mazeApplyTrafficEvidence fills in-memory N404/Hit Surface buckets for the
// analysis pass when settings.maze_traffic_evidence is enabled.
func (s *Server) mazeApplyTrafficEvidence(endpoints []mazedetect.Endpoint) {
	if s == nil || s.m == nil || s.m.pg == nil || !mazeTrafficEvidenceEnabled(s.m.pg) ||
		s.m.traffic == nil || s.m.traffic.DB() == nil || len(endpoints) == 0 {
		return
	}
	allowed := make(map[string]bool, len(endpoints))
	for _, ep := range endpoints {
		if h := mazeNormTrafficHost(ep.Host); h != "" {
			allowed[h] = true
		}
	}
	hosts := mazedetect.SortedAllowedHosts(allowed)
	if len(hosts) == 0 {
		return
	}
	if len(hosts) > mazeTrafficMaxHosts {
		hosts = hosts[:mazeTrafficMaxHosts]
	}

	placeholders := make([]string, len(hosts))
	args := make([]any, len(hosts))
	for i, h := range hosts {
		placeholders[i] = "?"
		args[i] = h
	}
	query := `SELECT COALESCE(e.host,''), COALESCE(e.url_template,''), COALESCE(e.method,''), e.status,
		substr(COALESCE(b.resp_body, X''), 1, ` + itoa(mazeTrafficMaxBodySample) + `)
		FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id
		WHERE e.host IN (` + strings.Join(placeholders, ",") + `)
		ORDER BY e.host, e.id LIMIT ` + itoa(mazeTrafficMaxExchanges)
	rows, err := s.m.traffic.DB().Query(query, args...)
	if err != nil {
		log.Printf("[maze] 被动 traffic 读取失败: %v", err)
		return
	}
	defer rows.Close()
	var exchanges []mazedetect.TrafficExchange
	for rows.Next() {
		var ex mazedetect.TrafficExchange
		var body []byte
		if err := rows.Scan(&ex.Host, &ex.Path, &ex.Method, &ex.Status, &body); err != nil {
			log.Printf("[maze] 被动 traffic 扫描失败: %v", err)
			return
		}
		ex.RespBody = body
		exchanges = append(exchanges, ex)
	}
	if err := rows.Err(); err != nil {
		log.Printf("[maze] 被动 traffic 迭代失败: %v", err)
		return
	}
	ev := mazedetect.ExtractTrafficEvidence(exchanges, allowed)
	for i := range endpoints {
		if endpoints[i].Surface == nil {
			continue
		}
		if bucket, ok := ev.HostN404[mazeNormTrafficHost(endpoints[i].Host)]; ok {
			endpoints[i].Surface.N404 = bucket
		}
		if ev.Hit != "" {
			endpoints[i].Surface.Hit = ev.Hit
		}
	}
}

func mazeNormTrafficHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if u, err := url.Parse("http://" + h); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return h
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
