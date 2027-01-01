package db

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// TestTTHMazeSignalsAndConstraintsPG 覆盖 §40.6：两个新信号标签的合法性、
// 来源/置信度硬约束、以及与既有信号的跨名佐证。
func TestTTHMazeSignalsAndConstraintsPG(t *testing.T) {
	d, taskID, assetID, intentID := tthSetup(t)

	in := func(port int, source, signal, conf string) TaskTargetHoneypotInput {
		intent := intentID
		if source == "detector" {
			intent = 0 // detector 管道信号无意图归属（§37.1）
		}
		return TaskTargetHoneypotInput{
			TaskID: taskID, AssetID: assetID, IntentID: intent,
			Port: port, Scheme: "http", Source: source, Signal: signal, Confidence: conf,
		}
	}

	// maze_consistency 仅允许 detector 来源（worker 被 db 层拒绝）。
	if _, err := d.RecordTaskTargetHoneypotSignal(in(8080, "worker", "maze_consistency", "medium")); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("worker maze_consistency must be rejected, got %v", err)
	}
	// excessive_ease 仅允许 worker/operator，且不得 high。
	if _, err := d.RecordTaskTargetHoneypotSignal(in(8080, "detector", "excessive_ease", "medium")); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("detector excessive_ease must be rejected, got %v", err)
	}
	if _, err := d.RecordTaskTargetHoneypotSignal(in(8080, "worker", "excessive_ease", "high")); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("high excessive_ease must be rejected, got %v", err)
	}
	if _, err := d.RecordTaskTargetHoneypotSignal(in(8080, "operator", "excessive_ease", "high")); !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("operator high excessive_ease must be rejected, got %v", err)
	}

	// detector 登记 maze_consistency medium → suspected + auto_verify。
	dec, err := d.RecordTaskTargetHoneypotSignal(in(8080, "detector", "maze_consistency", "medium"))
	if err != nil {
		t.Fatalf("detector maze_consistency: %v", err)
	}
	if dec.Risk == nil || dec.Risk.Signal != "maze_consistency" || dec.Risk.Source != "detector" ||
		dec.Risk.Confidence != "medium" || dec.Risk.Status != TTHStatusSuspected {
		t.Fatalf("unexpected maze risk: %+v", dec.Risk)
	}
	if !TTHAutoVerifyEligible(dec.Risk) {
		t.Fatal("maze_consistency medium must be auto_verify eligible")
	}

	// worker excessive_ease medium 同一端点 → 跨来源跨信号佐证（2+2>=3）。
	dec2, err := d.RecordTaskTargetHoneypotSignal(in(8080, "worker", "excessive_ease", "medium"))
	if err != nil {
		t.Fatalf("worker excessive_ease: %v", err)
	}
	if !dec2.EndpointCorroborated {
		t.Fatalf("detector maze_consistency + worker excessive_ease must corroborate, got %+v", dec2)
	}
	if dec2.Risk.Signal != "excessive_ease" || dec2.Risk.Source != "worker" {
		t.Fatalf("unexpected overwrite on suspected row: %+v", dec2.Risk)
	}

	// 同源同类重复不佐证：worker 再报一次 excessive_ease → previous.Source == current.Source。
	dec3, err := d.RecordTaskTargetHoneypotSignal(in(8080, "worker", "excessive_ease", "medium"))
	if err != nil {
		t.Fatal(err)
	}
	if dec3.EndpointCorroborated {
		t.Fatal("same-source same-signal repeat must not corroborate")
	}

	// operator（planner 交接通道）可以上报 excessive_ease，medium 合法。
	if _, err := d.RecordTaskTargetHoneypotSignal(in(8081, "operator", "excessive_ease", "medium")); err != nil {
		t.Fatalf("operator excessive_ease medium: %v", err)
	}
}

// TestTTHMazeRevivalClearsVerificationPG：resolved 行被新信号（§40 digest 变化）
// 复活回 suspected 时，上一轮核验派发/裁决留痕必须清空，否则新线索永远
// 无法 auto_verify。
func TestTTHMazeRevivalClearsVerificationPG(t *testing.T) {
	d, taskID, assetID, _ := tthSetup(t)
	in := TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "maze_consistency", Confidence: "medium",
	}
	dec, err := d.RecordTaskTargetHoneypotSignal(in)
	if err != nil {
		t.Fatal(err)
	}
	riskID := dec.Risk.ID
	var verIntent int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent', jsonb_build_object('summary','离线核验蜜罐线索','target_honeypot_risk_id',$2::bigint))
		RETURNING id`, d.explorationIDOf(taskID), riskID).Scan(&verIntent); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`, verIntent, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DispatchTaskTargetHoneypotVerification(taskID, riskID, verIntent); err != nil {
		t.Fatal(err)
	}
	resolved, err := d.ReviewTaskTargetHoneypot(taskID, riskID, verIntent, "false_positive")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Status != TTHStatusResolved || resolved.ReviewVerdict != "false_positive" {
		t.Fatalf("unexpected resolved row: %+v", resolved)
	}

	// 新信号（簇构成变化）→ 复活为全新 suspected。
	dec2, err := d.RecordTaskTargetHoneypotSignal(in)
	if err != nil {
		t.Fatal(err)
	}
	r := dec2.Risk
	if r.Status != TTHStatusSuspected || r.VerificationIntentID != nil || r.ReviewedAt != nil || r.ReviewVerdict != "" {
		t.Fatalf("revival must clear verification trail: %+v", r)
	}
	if !TTHAutoVerifyEligible(r) {
		t.Fatal("revived lead must be auto_verify eligible again")
	}
}

// TestMazeEndpointsQueryPG：任务端点取数（assets.task_ids ∪ task_asset_links）、
// 端点三元组推导、maze 证据读取与扫描任务列表。
func TestMazeEndpointsQueryPG(t *testing.T) {
	d, taskID, assetID, _ := tthSetup(t)

	// 资产 1：走 assets.task_ids；配成 http 服务并写入 surface。
	if _, err := d.Exec(`UPDATE assets SET service_type='http',
		extra='{"honeypot_surface":{"v":1,"at":1796000000,"st":200,"hdr":"abc"}}'::jsonb
		WHERE id=$1`, assetID); err != nil {
		t.Fatal(err)
	}
	// 资产 2：只通过 task_asset_links 关联，带 surface + maze 摘要。
	var linkedID int64
	if err := d.QueryRow(`INSERT INTO assets(type, url, port, service_type, task_ids, extra, last_seen)
		VALUES ('service','https://linked.invalid:8443/app',8443,'http','{}',
		        '{"honeypot_surface":{"v":1,"at":1796000001,"st":404},"honeypot_maze":{"score":0.62,"confidence":"medium","families":["sen","tok"],"peers":4,"digest":"a1b2c3d4","at":1796000100,"tainted":true}}'::jsonb, $1)
		RETURNING id`, time.Now()).Scan(&linkedID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, linkedID) })
	if _, err := d.Exec(`INSERT INTO task_asset_links(task_id, asset_id) VALUES ($1,$2)`, taskID, linkedID); err != nil {
		t.Fatal(err)
	}
	// 资产 3：非 http 服务 / 无 surface，不应入选。
	var noiseID int64
	if err := d.QueryRow(`INSERT INTO assets(type, url, service_type, task_ids, extra, last_seen)
		VALUES ('service','http://noise.invalid/','http',ARRAY[$1]::bigint[],'{"honeypot_surface":{"v":1,"at":1,"st":200}}'::jsonb, $2)
		RETURNING id`, taskID, time.Now()).Scan(&noiseID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET service_type='other' WHERE id=$1`, noiseID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, noiseID) })

	eps, err := d.ListMazeEndpoints(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 {
		t.Fatalf("want 2 maze endpoints, got %d: %+v", len(eps), eps)
	}
	byID := map[int64]MazeEndpoint{}
	for _, ep := range eps {
		byID[ep.AssetID] = ep
	}
	e1, ok := byID[assetID]
	if !ok || e1.Scheme != "http" || e1.Host != "tth-hp-test.invalid" || e1.Port != 8080 || len(e1.Surface) == 0 {
		t.Fatalf("asset1 endpoint: %+v", e1)
	}
	e2, ok := byID[linkedID]
	if !ok || e2.Scheme != "https" || e2.Host != "linked.invalid" || e2.Port != 8443 {
		t.Fatalf("linked endpoint: %+v", e2)
	}
	if len(e2.Maze) == 0 {
		t.Fatalf("linked maze evidence missing: %+v", e2)
	}
	var mx map[string]any
	if err := json.Unmarshal(e2.Maze, &mx); err != nil || mx["digest"] != "a1b2c3d4" {
		t.Fatalf("linked maze raw=%s err=%v", e2.Maze, err)
	}

	// 扫描任务列表包含本任务（新建/更新于 7 天内）。
	tasks, err := d.ListMazeScanTasks(500)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range tasks {
		if id == taskID {
			found = true
		}
	}
	if !found {
		t.Fatalf("ListMazeScanTasks missing task %d", taskID)
	}

	// 证据摘要（planner 态势用）：score/families/peers，不带 digest/at。
	ev := d.AssetMazeEvidence(linkedID)
	if ev == nil {
		t.Fatal("expected maze evidence for linked asset")
	}
	if ev["score"] != 0.62 || ev["peers"] != 4 {
		t.Fatalf("unexpected maze evidence: %+v", ev)
	}
	if fams, ok := ev["families"].([]string); !ok || len(fams) != 2 {
		t.Fatalf("unexpected families: %+v", ev["families"])
	}
	// §41 P3-B：tainted 必须透出到态势证据（资产凭证按污染处理）。
	if ev["tainted"] != true {
		t.Fatalf("maze evidence must surface tainted=true (P3-B), got: %+v", ev)
	}
	if d.AssetMazeEvidence(assetID) != nil {
		t.Fatal("asset without honeypot_maze must return nil evidence")
	}
}
