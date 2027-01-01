package db

// §41.3.2（P1，线索链拓扑通道）：把任务探索图与已有证据只读序列化成
// mazegraph.Graph。所有取数均为 SELECT，绝不修改 exploration_nodes，
// 也不新增任何网络请求或主动凭证尝试。

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/mazegraph"
)

const (
	topologyMaxNodes     = 4000
	topologyMaxEdges     = 8000
	topologyMaxAnchors   = 8000
	topologyMaxAssets    = 2000
	topologyMaxActivity  = 2000
	topologyMaxCreds     = 2000
	topologyMaxTextBytes = mazegraph.MaxEvidenceText
)

// TaskTopologyGraph builds the passive topology input for one task.
// An empty Graph is returned when the task has no exploration graph.
func (d *DB) TaskTopologyGraph(taskID int64) (mazegraph.Graph, error) {
	g := mazegraph.Graph{}
	if d == nil || taskID <= 0 {
		return g, nil
	}
	var expID int64
	err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&expID)
	if err != nil {
		return g, err
	}
	// 任务授权资产总数（assets.task_ids ∪ task_asset_links）与具体资产行。
	assetRows, err := d.Query(`
		SELECT a.id, COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,''),
		       COALESCE(a.page_title,''), COALESCE(a.port,0),
		       COALESCE(a.extra->'credential_reports','null'::jsonb)
		FROM assets a
		WHERE a.task_ids @> ARRAY[$1::bigint] OR EXISTS (
		      SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id)
		ORDER BY a.id LIMIT $2`, taskID, topologyMaxAssets)
	if err != nil {
		return g, err
	}
	defer assetRows.Close()
	hostByAsset := make(map[int64]string, topologyMaxAssets)
	for assetRows.Next() {
		var a mazegraph.Asset
		var domain, ip, rawURL, title string
		var assetPort int
		var creds json.RawMessage
		if err := assetRows.Scan(&a.ID, &domain, &ip, &rawURL, &title, &assetPort, &creds); err != nil {
			return g, err
		}
		a.Scheme, a.Host, a.Port = deriveMazeEndpoint(rawURL, domain, ip, assetPort)
		a.Title = title
		a.URL = rawURL
		g.Assets = append(g.Assets, a)
		g.TaskAssets++
		hostByAsset[a.ID] = a.Host
		collectCredentialReports(creds, &g.Credentials)
	}
	if err := assetRows.Err(); err != nil {
		return g, err
	}
	assetRows.Close()

	nodeRows, err := d.Query(`
		SELECT id, kind, state, COALESCE(payload,'{}'::jsonb)
		FROM exploration_nodes WHERE exploration_id=$1
		ORDER BY id LIMIT $2`, expID, topologyMaxNodes)
	if err != nil {
		return g, err
	}
	defer nodeRows.Close()
	for nodeRows.Next() {
		var n mazegraph.Node
		var payload []byte
		if err := nodeRows.Scan(&n.ID, &n.Kind, &n.State, &payload); err != nil {
			return g, err
		}
		n.Payload = append(json.RawMessage(nil), payload...)
		g.Nodes = append(g.Nodes, n)
	}
	if err := nodeRows.Err(); err != nil {
		return g, err
	}
	nodeRows.Close()

	// findings 表的 confirmed 状态作为权威成果计数来源（不改 intent 节点状态）。
	findRows, err := d.Query(`
		SELECT DISTINCT node_id FROM findings
		WHERE task_id=$1 AND status='confirmed' AND node_id IS NOT NULL
		ORDER BY node_id LIMIT $2`, taskID, topologyMaxNodes)
	if err != nil {
		return g, err
	}
	defer findRows.Close()
	for findRows.Next() {
		var nid int64
		if err := findRows.Scan(&nid); err != nil {
			return g, err
		}
		g.ConfirmedFindings = append(g.ConfirmedFindings, nid)
	}
	if err := findRows.Err(); err != nil {
		return g, err
	}
	findRows.Close()

	edgeRows, err := d.Query(`
		SELECT src_id, dst_id, rel FROM exploration_edges
		WHERE exploration_id=$1 ORDER BY src_id, dst_id LIMIT $2`, expID, topologyMaxEdges)
	if err != nil {
		return g, err
	}
	defer edgeRows.Close()
	for edgeRows.Next() {
		var e mazegraph.Edge
		if err := edgeRows.Scan(&e.Src, &e.Dst, &e.Rel); err != nil {
			return g, err
		}
		g.Edges = append(g.Edges, e)
	}
	if err := edgeRows.Err(); err != nil {
		return g, err
	}
	edgeRows.Close()

	anchorRows, err := d.Query(`
		SELECT ea.node_id, ea.asset_id FROM exploration_anchors ea
		JOIN exploration_nodes n ON n.id=ea.node_id AND n.exploration_id=$1
		ORDER BY ea.node_id, ea.asset_id LIMIT $2`, expID, topologyMaxAnchors)
	if err != nil {
		return g, err
	}
	defer anchorRows.Close()
	for anchorRows.Next() {
		var a mazegraph.Anchor
		if err := anchorRows.Scan(&a.NodeID, &a.AssetID); err != nil {
			return g, err
		}
		g.Anchors = append(g.Anchors, a)
	}
	if err := anchorRows.Err(); err != nil {
		return g, err
	}
	anchorRows.Close()

	// 被动结构化证据：只扫节点 payload 的明确文本字段与 activity 摘要/元数据。
	for _, n := range g.Nodes {
		text, trunc := evidenceFromPayload(n.Payload)
		if text == "" && !trunc {
			continue
		}
		g.Evidence = append(g.Evidence, mazegraph.EvidenceText{
			NodeID: n.ID, Host: hostForNode(n.ID, g.Anchors, hostByAsset),
			Text: text, Truncated: trunc,
		})
		collectCredentialReports(json.RawMessage(payloadField(n.Payload, "credential_reports")), &g.Credentials)
	}

	actRows, err := d.Query(`
		SELECT COALESCE(node_id,0), COALESCE(summary,''), COALESCE(metadata,'{}'::jsonb)
		FROM activity WHERE exploration_id=$1
		  AND kind IN ('tool_result','result','text')
		ORDER BY id DESC LIMIT $2`, expID, topologyMaxActivity)
	if err != nil {
		return g, err
	}
	defer actRows.Close()
	for actRows.Next() {
		var nid int64
		var summary string
		var meta json.RawMessage
		if err := actRows.Scan(&nid, &summary, &meta); err != nil {
			return g, err
		}
		trunc := false
		var m map[string]any
		if json.Unmarshal(meta, &m) == nil {
			for _, k := range []string{"truncated", "output_truncated", "context_truncated", "partial"} {
				if b, ok := m[k].(bool); ok && b {
					trunc = true
					break
				}
			}
		}
		collectCredentialReports(json.RawMessage(payloadField(meta, "credential_reports")), &g.Credentials)
		if len(summary) > topologyMaxTextBytes {
			summary = summary[:topologyMaxTextBytes]
		}
		g.Evidence = append(g.Evidence, mazegraph.EvidenceText{
			NodeID: nid, Host: hostForNode(nid, g.Anchors, hostByAsset),
			Text: summary, Truncated: trunc,
		})
	}
	return g, actRows.Err()
}

func evidenceFromPayload(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", false
	}
	trunc := false
	for _, k := range []string{"truncated", "partial", "next_step"} {
		b, _ := m[k].(bool)
		if b {
			trunc = true
		}
	}
	parts := make([]string, 0, 4)
	for _, k := range []string{"summary", "description", "evidence", "hint"} {
		if s, ok := m[k].(string); ok && s != "" {
			parts = append(parts, s)
		}
	}
	text := strings.Join(parts, " ")
	if len(text) > topologyMaxTextBytes {
		text = text[:topologyMaxTextBytes]
	}
	return text, trunc
}

func payloadField(raw json.RawMessage, key string) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m[key]
}

func hostForNode(nodeID int64, anchors []mazegraph.Anchor, hostByAsset map[int64]string) string {
	for _, a := range anchors {
		if a.NodeID == nodeID {
			if h := hostByAsset[a.AssetID]; h != "" {
				return h
			}
		}
	}
	return ""
}

// collectCredentialReports reads only already-reported credential evidence from
// assets.extra / node payload / activity metadata. Keys are hashed before they
// enter the analyzer so plaintext secrets never leave the database layer.
// Supported shapes:
//   [{"key":"...","host":"...","valid":true}, ...]
//   {"<key>": ["host1","host2"]}
//   {"<key>": [{"host":"...","valid":true}, ...]}
func collectCredentialReports(raw json.RawMessage, out *[]mazegraph.CredentialReport) {
	if len(raw) == 0 || string(raw) == "null" || len(*out) >= topologyMaxCreds {
		return
	}
	var arr []struct {
		Key   string `json:"key"`
		Host  string `json:"host"`
		Valid *bool  `json:"valid"`
	}
	if json.Unmarshal(raw, &arr) == nil {
		for _, item := range arr {
			if len(*out) >= topologyMaxCreds {
				return
			}
			valid := true
			if item.Valid != nil {
				valid = *item.Valid
			}
			*out = append(*out, mazegraph.CredentialReport{
				Key: hashCredKey(item.Key), Host: item.Host, Valid: valid,
			})
		}
		return
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return
	}
	for key, val := range obj {
		if len(*out) >= topologyMaxCreds {
			return
		}
		hk := hashCredKey(key)
		var hosts []string
		if json.Unmarshal(val, &hosts) == nil {
			for _, h := range hosts {
				*out = append(*out, mazegraph.CredentialReport{Key: hk, Host: h, Valid: true})
			}
			continue
		}
		var items []struct {
			Host  string `json:"host"`
			Valid *bool  `json:"valid"`
		}
		if json.Unmarshal(val, &items) == nil {
			for _, it := range items {
				valid := true
				if it.Valid != nil {
					valid = *it.Valid
				}
				*out = append(*out, mazegraph.CredentialReport{Key: hk, Host: it.Host, Valid: valid})
			}
		}
	}
}

func hashCredKey(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	sum := sha1.Sum([]byte(s))
	return "c:" + hex.EncodeToString(sum[:])[:12]
}

// parseTopologyDigest reads assets.extra.honeypot_maze.topology.digest —
// the idempotency key used by mazeEmitAllowed for maze_topology signals.
func parseTopologyDigest(raw json.RawMessage) string {
	var mx struct {
		Topology struct {
			Digest string `json:"digest"`
		} `json:"topology"`
	}
	if json.Unmarshal(raw, &mx) != nil {
		return ""
	}
	return mx.Topology.Digest
}

// AssetTopologyDigest reads assets.extra.honeypot_maze.topology.digest,
// the idempotency key for maze_topology signals on that asset.
func (d *DB) AssetTopologyDigest(assetID int64) string {
	if d == nil || assetID <= 0 {
		return ""
	}
	var raw []byte
	err := d.QueryRow(`SELECT COALESCE(extra->'honeypot_maze','null'::jsonb) FROM assets WHERE id=$1`, assetID).Scan(&raw)
	if err != nil {
		return ""
	}
	return parseTopologyDigest(raw)
}

// TopologyEvidenceCompact returns the compact topology block written to
// assets.extra.honeypot_maze.topology (bounded, no timestamps, no raw text).
func TopologyEvidenceCompact(m *mazegraph.Metrics) map[string]any {
	chain := m.ChainNodes
	if len(chain) > 32 {
		chain = chain[:32]
	}
	ids := make([]string, 0, len(chain))
	for _, id := range chain {
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	return map[string]any{
		"L":           m.L,
		"B":           round3(m.B),
		"C":           round3(m.C),
		"T":           m.T,
		"G":           round3(m.G),
		"R":           round3(m.R),
		"chain_nodes": ids,
		"digest":      m.Digest,
	}
}

func round3(v float64) float64 {
	return float64(int(v*1000+0.5)) / 1000
}
