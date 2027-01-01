package agent

// §37.2 蜜罐线索工具的角色与校验矩阵测试。
// worker：只能报当前意图、禁 analysis_summary；planner：必须引用意图 +
// analysis_summary、置信度封顶 medium；review 工具仅 planner 可调。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

func tthToolSetup(t *testing.T) (*db.DB, *db.ExplorationStore, int64, int64, int64) {
	t.Helper()
	d := testDB(t)
	task, err := d.CreateTask("tth 工具测试", "验证 §37.2 工具", nil, 0, 0)
	if err != nil {
		t.Skipf("cannot create task (PG unavailable?): %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_target_honeypots WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		_ = d.Close()
	})
	return d, d.Exploration(task.ExplorationID), task.ID, task.ExplorationID, 0
}

func callTool(t *testing.T, tool actool.CoreTool, payload map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("tool Call error: %v", err)
	}
	return res.Flatten()
}

func TestReportTargetHoneypotSignalWorkerPG(t *testing.T) {
	d, ts, taskID, _, _ := tthToolSetup(t)
	_ = d
	var intentID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent','{"title":"tth tool"}'::jsonb) RETURNING id`,
		ts.ID()).Scan(&intentID); err != nil {
		t.Fatal(err)
	}

	var captured db.TaskTargetHoneypotInput
	set := NewToolSet(ts, "worker")
	set.SetTaskID(taskID)
	set.SetOwnerNode(intentID)
	set.SetTargetHoneypotReporter(func(in db.TaskTargetHoneypotInput) (db.TaskTargetHoneypotSignalDecision, error) {
		captured = in
		return db.TaskTargetHoneypotSignalDecision{Risk: &db.TaskTargetHoneypot{ID: 42, Status: db.TTHStatusSuspected}}, nil
	})

	// worker 带 analysis_summary → 拒绝。
	out := callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 8080, "scheme": "http",
		"signal": "interaction_trap", "confidence": "medium",
		"analysis_summary": "worker 不得携带",
	})
	if !containsErr(out, "analysis_summary") {
		t.Fatalf("worker with analysis_summary must be rejected, got: %s", out)
	}

	// worker 显式引用 intent_id → 拒绝（只能用当前执行意图）。
	out = callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 8080, "scheme": "http",
		"signal": "interaction_trap", "confidence": "medium", "intent_id": 999,
	})
	if !containsErr(out, "Worker 只能引用当前执行意图") {
		t.Fatalf("worker with explicit intent_id must be rejected, got: %s", out)
	}

	// 合法上报：intent 强制为 ownerNode、source=worker、risk_id 透传。
	out = callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 8080, "scheme": "tcp",
		"signal": "interaction_trap", "confidence": "high",
	})
	if captured.Source != "worker" || captured.IntentID != intentID || captured.Scheme != "tcp" {
		t.Fatalf("captured input = %+v", captured)
	}
	if !jsonContains(out, `"risk_id":42`) {
		t.Fatalf("risk_id must be surfaced to the worker, got: %s", out)
	}

	// 非法 signal / confidence 枚举拒绝。
	out = callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 8080, "scheme": "http",
		"signal": "made_up", "confidence": "low",
	})
	if !containsErr(out, "signal") {
		t.Fatalf("invalid signal must be rejected, got: %s", out)
	}
}

func TestReportTargetHoneypotSignalPlannerPG(t *testing.T) {
	d, ts, taskID, _, _ := tthToolSetup(t)
	_ = d
	var workerIntent int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent','{"title":"done worker intent"}'::jsonb) RETURNING id`,
		ts.ID()).Scan(&workerIntent); err != nil {
		t.Fatal(err)
	}

	var captured db.TaskTargetHoneypotInput
	set := NewToolSet(ts, "planner")
	set.SetTaskID(taskID)
	set.SetTargetHoneypotReporter(func(in db.TaskTargetHoneypotInput) (db.TaskTargetHoneypotSignalDecision, error) {
		captured = in
		return db.TaskTargetHoneypotSignalDecision{Risk: &db.TaskTargetHoneypot{ID: 7, Status: db.TTHStatusSuspected}}, nil
	})

	// planner 报 high → 拒绝（封顶 medium）。
	out := callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 80, "scheme": "http", "intent_id": workerIntent,
		"signal": "inconsistent_service", "confidence": "high",
		"analysis_summary": "摘要",
	})
	if !containsErr(out, "low 或 medium") {
		t.Fatalf("planner high confidence must be rejected, got: %s", out)
	}

	// planner 缺 analysis_summary → 拒绝。
	out = callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 80, "scheme": "http", "intent_id": workerIntent,
		"signal": "inconsistent_service", "confidence": "low",
	})
	if !containsErr(out, "analysis_summary") {
		t.Fatalf("planner without summary must be rejected, got: %s", out)
	}

	// 合法交接：source=operator、字段透传。
	out = callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 80, "scheme": "https", "intent_id": workerIntent,
		"signal": "inconsistent_service", "confidence": "medium",
		"analysis_summary": "最强蜜罐解释/最强正常解释",
	})
	if captured.Source != "operator" || captured.IntentID != workerIntent || captured.Confidence != "medium" {
		t.Fatalf("captured input = %+v", captured)
	}
	if !jsonContains(out, `"verification_intent_required":true`) {
		t.Fatalf("planner suspected handoff must request verification intent, got: %s", out)
	}
}

func TestReviewTargetHoneypotRoleGate(t *testing.T) {
	_, ts, taskID, _, _ := tthToolSetup(t)
	// worker 调 review → 拒绝。
	set := NewToolSet(ts, "worker")
	set.SetTaskID(taskID)
	set.SetTargetHoneypotReviewReporter(func(taskID, riskID, verificationIntentID int64, verdict string) (*db.TaskTargetHoneypot, error) {
		t.Fatal("review reporter must not be called for worker")
		return nil, nil
	})
	out := callTool(t, set.reviewTargetHoneypot(), map[string]any{
		"risk_id": 1, "verification_intent_id": 2, "verdict": "confirmed",
	})
	if !containsErr(out, "仅由主 Agent") {
		t.Fatalf("worker review must be gated, got: %s", out)
	}
	// planner 非法 verdict → 拒绝。
	setP := NewToolSet(ts, "planner")
	setP.SetTaskID(taskID)
	setP.SetTargetHoneypotReviewReporter(func(taskID, riskID, verificationIntentID int64, verdict string) (*db.TaskTargetHoneypot, error) {
		t.Fatal("review reporter must not be called for invalid verdict")
		return nil, nil
	})
	out = callTool(t, setP.reviewTargetHoneypot(), map[string]any{
		"risk_id": 1, "verification_intent_id": 2, "verdict": "maybe",
	})
	if !containsErr(out, "confirmed") {
		t.Fatalf("invalid verdict must be rejected, got: %s", out)
	}
}

func containsErr(s, want string) bool { return strings.Contains(s, want) }

func jsonContains(s, sub string) bool { return strings.Contains(s, sub) }

// §40：excessive_ease 只允许 low/medium（worker 也不行 high），且 worker/planner
// 枚举均接纳；db 层还有第二道强制。
func TestReportTargetHoneypotSignalExcessiveEasePG(t *testing.T) {
	d, ts, taskID, _, _ := tthToolSetup(t)
	_ = d
	var intentID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent','{"title":"tth excessive ease"}'::jsonb) RETURNING id`,
		ts.ID()).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	var captured db.TaskTargetHoneypotInput
	set := NewToolSet(ts, "worker")
	set.SetTaskID(taskID)
	set.SetOwnerNode(intentID)
	set.SetTargetHoneypotReporter(func(in db.TaskTargetHoneypotInput) (db.TaskTargetHoneypotSignalDecision, error) {
		captured = in
		return db.TaskTargetHoneypotSignalDecision{Risk: &db.TaskTargetHoneypot{ID: 9, Status: db.TTHStatusSuspected}}, nil
	})
	// worker excessive_ease high → 拒绝。
	out := callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 8080, "scheme": "http",
		"signal": "excessive_ease", "confidence": "high",
	})
	if !containsErr(out, "low 或 medium") {
		t.Fatalf("excessive_ease high must be rejected, got: %s", out)
	}
	// worker excessive_ease medium → 接受。
	out = callTool(t, set.reportTargetHoneypotSignal(), map[string]any{
		"asset_id": 7, "port": 8080, "scheme": "http",
		"signal": "excessive_ease", "confidence": "medium",
	})
	if captured.Signal != "excessive_ease" || captured.Source != "worker" || captured.Confidence != "medium" {
		t.Fatalf("captured=%+v out=%s", captured, out)
	}
}

// §40：planner 态势对 maze_consistency 线索附证据摘要，并给出软提醒 maze_alert；
// 全部解除后不再出现告警。
func TestTTHOverviewMazeEvidenceAndAlert(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(42)
	risks := []*db.TaskTargetHoneypot{
		{ID: 1, TaskID: 42, AssetID: 11, TargetPort: 443, TargetScheme: "https", Source: "detector", Signal: "maze_consistency", Confidence: "medium", Status: db.TTHStatusSuspected},
		{ID: 2, TaskID: 42, AssetID: 12, TargetPort: 443, TargetScheme: "https", Source: "detector", Signal: "maze_consistency", Confidence: "medium", Status: db.TTHStatusResolved, ReviewVerdict: "false_positive"},
	}
	ts.SetTargetHoneypotOverview(func(taskID int64) ([]*db.TaskTargetHoneypot, error) { return risks, nil })
	ts.SetTargetHoneypotMazeEvidence(func(assetID int64) map[string]any {
		if assetID != 11 {
			return nil
		}
		return map[string]any{"score": 0.62, "families": []string{"sen", "tok"}, "peers": 4}
	})
	rows, alert := ts.tthOverviewBlocks()
	if len(rows) != 2 {
		t.Fatalf("rows=%d", len(rows))
	}
	m, ok := rows[0]["maze"].(map[string]any)
	if !ok || m["score"] != 0.62 || m["peers"] != 4 {
		t.Fatalf("maze evidence missing on unflagged maze lead: %+v", rows[0])
	}
	if _, has := rows[1]["maze"]; has {
		t.Fatalf("resolved asset without evidence must not carry maze block: %+v", rows[1])
	}
	if alert == nil || alert["flagged_endpoints"] != 1 || alert["confirmed_endpoints"] != 0 {
		t.Fatalf("alert=%+v", alert)
	}
	if !strings.Contains(alert["guidance"].(string), "迷宫型蜜罐") {
		t.Fatalf("guidance=%v", alert["guidance"])
	}

	// 只剩已解除线索 → 不再告警，但线索仍保留 resolved 供审计。
	risks = risks[1:]
	if _, alert := ts.tthOverviewBlocks(); alert != nil {
		t.Fatalf("resolved-only task must not alert: %+v", alert)
	}
}

// §41 P1：maze_topology 线索附 topology 摘要，并与 maze_consistency 合并 maze_alert。
func TestTTHOverviewTopologyEvidenceAndAlert(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(43)
	risks := []*db.TaskTargetHoneypot{
		{ID: 1, TaskID: 43, AssetID: 21, TargetPort: 443, TargetScheme: "https", Source: "detector", Signal: "maze_topology", Confidence: "medium", Status: db.TTHStatusSuspected},
		{ID: 2, TaskID: 43, AssetID: 22, TargetPort: 443, TargetScheme: "https", Source: "detector", Signal: "maze_consistency", Confidence: "medium", Status: db.TTHStatusSuspected},
		{ID: 3, TaskID: 43, AssetID: 23, TargetPort: 443, TargetScheme: "https", Source: "detector", Signal: "maze_topology", Confidence: "medium", Status: db.TTHStatusResolved, ReviewVerdict: "false_positive"},
	}
	ts.SetTargetHoneypotOverview(func(taskID int64) ([]*db.TaskTargetHoneypot, error) { return risks, nil })
	ts.SetTargetHoneypotMazeEvidence(func(assetID int64) map[string]any {
		switch assetID {
		case 21:
			return map[string]any{
				"peers": 3,
				"topology": map[string]any{
					"L": 10, "B": 0.9, "C": 0.0, "T": 2, "G": 0.0, "R": 0.1,
					"chain_nodes": []string{"101", "102"}, "digest": "t1:abc",
				},
			}
		case 22:
			return map[string]any{"score": 0.8, "families": []string{"sen", "tok"}, "peers": 4}
		}
		return nil
	})
	rows, alert := ts.tthOverviewBlocks()
	if len(rows) != 3 {
		t.Fatalf("rows=%d", len(rows))
	}
	topo, ok := rows[0]["topology"].(map[string]any)
	if !ok || topo["L"] != 10 || topo["T"] != 2 || topo["digest"] != "t1:abc" || topo["peers"] != 3 {
		t.Fatalf("topology evidence missing: %+v", rows[0])
	}
	if _, has := rows[2]["topology"]; has {
		t.Fatalf("resolved asset must not carry topology block: %+v", rows[2])
	}
	if alert == nil || alert["flagged_endpoints"] != 2 || alert["confirmed_endpoints"] != 0 {
		t.Fatalf("merged maze_alert want 2 flagged, got %+v", alert)
	}
}
