package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/mazegraph"
)

func TestTopologyEvidenceCompactAndDigestParse(t *testing.T) {
	m := &mazegraph.Metrics{
		L: 10, B: 0.9, C: 0, T: 2, G: 0.66, R: 0.1,
		ChainNodes: []int64{101, 102, 103}, Digest: "t1:abcdef123456",
	}
	compact := TopologyEvidenceCompact(m)
	if compact["L"] != 10 || compact["digest"] != "t1:abcdef123456" || compact["B"] != 0.9 {
		t.Fatalf("unexpected compact topology: %+v", compact)
	}
	raw, _ := json.Marshal(map[string]any{"topology": compact})
	if got := parseTopologyDigest(raw); got != "t1:abcdef123456" {
		t.Fatalf("digest want t1:abcdef123456, got %q", got)
	}
	if got := parseTopologyDigest(json.RawMessage(`{}`)); got != "" {
		t.Fatalf("missing topology must return empty digest, got %q", got)
	}
}

func TestTTHMazeTopologySignalPG(t *testing.T) {
	d, taskID, assetID, intentID := tthSetup(t)
	in := TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "maze_topology", Confidence: "medium",
	}
	// 非 detector 来源被 db 层拒绝。
	bad := in
	bad.Source = "worker"
	if _, err := d.RecordTaskTargetHoneypotSignal(bad); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("worker maze_topology must be rejected, got %v", err)
	}
	bad.Source = "operator"
	if _, err := d.RecordTaskTargetHoneypotSignal(bad); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("operator maze_topology must be rejected, got %v", err)
	}
	dec, err := d.RecordTaskTargetHoneypotSignal(in)
	if err != nil {
		t.Fatalf("detector maze_topology: %v", err)
	}
	if dec.Risk == nil || dec.Risk.Signal != "maze_topology" || dec.Risk.Source != "detector" ||
		dec.Risk.Status != TTHStatusSuspected || !TTHAutoVerifyEligible(dec.Risk) {
		t.Fatalf("unexpected maze_topology risk: %+v", dec.Risk)
	}
	// 跨 source + 跨 signal 佐证：detector maze_topology + worker excessive_ease。
	corrob := in
	corrob.Source, corrob.Signal, corrob.IntentID = "worker", "excessive_ease", intentID
	dec2, err := d.RecordTaskTargetHoneypotSignal(corrob)
	if err != nil {
		t.Fatal(err)
	}
	if !dec2.EndpointCorroborated {
		t.Fatalf("maze_topology + excessive_ease must corroborate: %+v", dec2)
	}
}

func TestTaskTopologyGraphPG(t *testing.T) {
	d, taskID, assetID, firstIntent := tthSetup(t)
	if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`, firstIntent, assetID); err != nil {
		t.Fatal(err)
	}
	prevIntent := firstIntent
	intents := []int64{firstIntent}
	created := []int64{assetID}
	// 补 9 跳线性链：每跳一个新 intent + 一个新资产（共 10 跳）。
	for i := 2; i <= 10; i++ {
		var nid, aid int64
		if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, state, payload)
			VALUES ($1,'intent','done',jsonb_build_object('summary','follow lead')) RETURNING id`,
			d.explorationIDOf(taskID)).Scan(&nid); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`INSERT INTO assets(type,url,domain,task_ids,page_title,last_seen)
			VALUES ('service', $1, $2, ARRAY[$3]::bigint[], $4, $5) RETURNING id`,
			fmt.Sprintf("http://chain-%d.example:8080/", i), fmt.Sprintf("chain-%d.example", i),
			taskID, fmt.Sprintf("title %d", i), time.Now()).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		created = append(created, aid)
		intents = append(intents, nid)
		if _, err := d.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
			VALUES ($1,$2,'spawns',$3)`, d.explorationIDOf(taskID), prevIntent, nid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`, nid, aid); err != nil {
			t.Fatal(err)
		}
		prevIntent = nid
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE id = ANY($1)`, created)
	})
	// 两条结构性截断证据（activity.metadata 显式布尔 + summary 标记）。
	if _, err := d.Exec(`INSERT INTO activity(exploration_id, node_id, kind, summary, metadata)
		VALUES ($1,$2,'tool_result','partial response needs next-step','{"truncated":true}'::jsonb),
		       ($1,$3,'tool_result','fragment shard 1/2','{}'::jsonb)`,
		d.explorationIDOf(taskID), intents[1], intents[3]); err != nil {
		t.Fatal(err)
	}
	// 已上报凭证证据：key 必须以哈希形式进入分析器，绝不含明文。
	if _, err := d.Exec(`UPDATE assets SET extra=$1::jsonb WHERE id=$2`,
		`{"credential_reports":[{"key":"SUPER-SECRET-PLAINTEXT","host":"chain-1.example","valid":true},{"key":"SUPER-SECRET-PLAINTEXT","host":"chain-4.example","valid":true}]}`,
		created[0]); err != nil {
		t.Fatal(err)
	}

	g, err := d.TaskTopologyGraph(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if g.TaskAssets < 10 || len(g.Nodes) < 10 || len(g.Edges) < 9 || len(g.Anchors) < 10 {
		t.Fatalf("incomplete topology graph: assets=%d nodes=%d edges=%d anchors=%d",
			g.TaskAssets, len(g.Nodes), len(g.Edges), len(g.Anchors))
	}
	for _, c := range g.Credentials {
		if strings.Contains(c.Key, "SUPER-SECRET") {
			t.Fatal("plaintext credential key must never leave db layer")
		}
	}
	m := mazegraph.Analyze(g)
	if !m.WouldEmit || m.L < 10 || m.T < 2 {
		t.Fatalf("expected synthetic chain hit: %+v", m)
	}
	if len(m.ChainAssets) == 0 || m.Digest == "" {
		t.Fatalf("digest/chain missing: %+v", m)
	}
	// confirmed finding 同步：出现有效成果率 C>0 后不再命中。
	if _, err := d.Exec(`INSERT INTO findings(task_id, node_id, status) VALUES ($1,$2,'confirmed')`,
		taskID, intents[0]); err != nil {
		t.Fatal(err)
	}
	g2, err := d.TaskTopologyGraph(taskID)
	if err != nil {
		t.Fatal(err)
	}
	m2 := mazegraph.Analyze(g2)
	if m2.C <= 0 || m2.WouldEmit {
		t.Fatalf("confirmed finding must suppress topology hit: C=%.3f emit=%v", m2.C, m2.WouldEmit)
	}
}
