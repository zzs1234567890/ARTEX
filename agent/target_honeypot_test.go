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
