package db

// §40（v12）：迷宫型蜜罐信号包 —— 扫描器取数与证据读取。
// 只做查询；评分/抽取在纯函数包 mazedetect，登记走既有
// RecordTaskTargetHoneypotSignal / MergeExtra。

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// MazeEndpoint is one task HTTP service endpoint carrying a honeypot_surface
// fingerprint, already normalized to a concrete scheme/host/port endpoint.
type MazeEndpoint struct {
	AssetID int64
	URL     string
	Host    string
	Port    int
	Scheme  string
	Title   string
	Surface json.RawMessage
	Maze    json.RawMessage
}

// ListMazeScanTasks returns alive tasks updated within the last 7 days
// (newest first), bounded by limit. This is the scanner's work list.
func (d *DB) ListMazeScanTasks(limit int) ([]int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`
		SELECT id FROM tasks
		WHERE deleted_at IS NULL AND updated_at > NOW() - INTERVAL '7 days'
		ORDER BY updated_at DESC, id DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListMazeEndpoints returns the task's HTTP service assets that carry a
// honeypot_surface fingerprint. Membership is the union of assets.task_ids and
// task_asset_links (same union the rest of the task asset views use).
func (d *DB) ListMazeEndpoints(taskID int64) ([]MazeEndpoint, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
		SELECT a.id, COALESCE(a.url,''), COALESCE(a.domain,''), COALESCE(a.ip,''),
		       COALESCE(a.page_title,''), COALESCE(a.port,0),
		       a.extra->'honeypot_surface', COALESCE(a.extra->'honeypot_maze','null'::jsonb)
		FROM assets a
		WHERE a.type='service' AND a.service_type='http'
		  AND a.extra ? 'honeypot_surface'
		  AND (a.task_ids @> ARRAY[$1::bigint] OR EXISTS (
		        SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id))
		ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MazeEndpoint
	for rows.Next() {
		var ep MazeEndpoint
		var rawURL, domain, ip, title string
		var assetPort int
		var surface, maze []byte
		if err := rows.Scan(&ep.AssetID, &rawURL, &domain, &ip, &title, &assetPort, &surface, &maze); err != nil {
			return nil, err
		}
		if len(surface) == 0 {
			continue
		}
		ep.URL = rawURL
		ep.Title = title
		ep.Surface = append(json.RawMessage(nil), surface...)
		if len(maze) > 0 && string(maze) != "null" {
			ep.Maze = append(json.RawMessage(nil), maze...)
		}
		ep.Scheme, ep.Host, ep.Port = deriveMazeEndpoint(rawURL, domain, ip, assetPort)
		if ep.Host == "" || ep.Port < 1 || ep.Port > 65535 {
			continue
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

// deriveMazeEndpoint resolves scheme/host/port from url > domain > ip and the
// asset port, defaulting to http://host:80 (https→443) when unspecified.
func deriveMazeEndpoint(rawURL, domain, ip string, assetPort int) (scheme, host string, port int) {
	scheme = "http"
	port = assetPort
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Host != "" {
		if s := strings.ToLower(u.Scheme); s == "http" || s == "https" {
			scheme = s
		}
		host = u.Hostname()
		if p, _ := strconv.Atoi(u.Port()); p > 0 {
			port = p
		}
	}
	if host == "" {
		host = strings.TrimSpace(domain)
	}
	if host == "" {
		host = strings.TrimSpace(ip)
	}
	if port < 1 || port > 65535 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	return scheme, host, port
}

// AssetMazeEvidence returns the compact maze evidence summary for the planner
// overview (assets.extra.honeypot_maze: score/families/peers plus §41 P1
// topology{L,B,C,T,G,R,chain_nodes,digest}). nil when absent.
func (d *DB) AssetMazeEvidence(assetID int64) map[string]any {
	if assetID <= 0 {
		return nil
	}
	var raw []byte
	err := d.QueryRow(`SELECT COALESCE(extra->'honeypot_maze', 'null'::jsonb) FROM assets WHERE id=$1`, assetID).
		Scan(&raw)
	if err != nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var m struct {
		Score      float64         `json:"score"`
		Confidence string          `json:"confidence"`
		Families   []string        `json:"families"`
		Peers      int             `json:"peers"`
		Tainted    bool            `json:"tainted"` // §41 P3-B：资产凭证按污染处理
		Topology   json.RawMessage `json:"topology"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	var topology map[string]any
	if len(m.Topology) > 0 && string(m.Topology) != "null" {
		_ = json.Unmarshal(m.Topology, &topology)
	}
	if len(m.Families) == 0 && len(topology) == 0 {
		return nil
	}
	out := make(map[string]any, 4)
	if len(m.Families) > 0 {
		out["score"] = m.Score
		out["families"] = m.Families
		out["peers"] = m.Peers
	}
	if m.Tainted {
		out["tainted"] = true
	}
	if len(topology) > 0 {
		out["topology"] = topology
	}
	return out
}
