package db

// §41.15 P3-E 蜜罐告警联动测试：
//   - 开关开：TTH 新登记（suspected）→ notification_events 出现 honeypot_alert
//     （快照含 task/asset/signal/digest）→ FanOutPendingEvents 产出投递；
//   - 开关关（默认）：0 事件；
//   - 同信号幂等重放（Changed=false）不产生第二条事件。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

func honeypotAlertTestDB(t *testing.T) *DB {
	t.Helper()
	d := notifyTestDB(t)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_deliveries WHERE event_id IN (SELECT id FROM notification_events WHERE kind=$1)`, notify.EventHoneypotAlert)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE kind=$1`, notify.EventHoneypotAlert)
		_, _ = d.Exec(`DELETE FROM notification_channels WHERE name LIKE '测试渠道-honeypot%'`)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingHoneypotAlertEnabled)
	})
	return d
}

func honeypotAlertFixture(t *testing.T, d *DB) (taskID, assetID int64) {
	t.Helper()
	task, err := d.CreateTask("P3-E 告警联动测试", "蜜罐线索→通知事件", nil, 0, 0)
	if err != nil {
		t.Skipf("cannot create task (PG unavailable?): %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_target_honeypots WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM task_asset_links WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	})
	var linked int64
	if err := d.QueryRow(`INSERT INTO assets(type, url, service_type, task_ids, extra, last_seen)
		VALUES ('service','http://p3e-alert.invalid:8080/','http',ARRAY[$1]::bigint[],
		        '{"honeypot_maze":{"score":0.9,"confidence":"high","families":["sen","tok","err"],"peers":3,"digest":"p3edigest1","tainted":true}}'::jsonb, NOW())
		RETURNING id`, task.ID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, linked) })
	if _, err := d.Exec(`INSERT INTO task_asset_links(task_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, task.ID, linked); err != nil {
		t.Fatal(err)
	}
	return task.ID, linked
}

func TestHoneypotAlertFanOutPG(t *testing.T) {
	d := honeypotAlertTestDB(t)
	ctx := context.Background()
	taskID, assetID := honeypotAlertFixture(t, d)

	// 开关默认关：登记不产生事件（验收线②）。用 9080 端点，不影响后续主断言端点。
	if _, err := d.RecordTaskTargetHoneypotSignal(TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 9080, Scheme: "http",
		Source: "detector", Signal: "maze_consistency", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind=$1`, notify.EventHoneypotAlert).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("alert disabled (default) must emit 0 events, got %d", n)
	}

	// 打开开关 → 登记 maze 线索 → 事件出现，快照含 task/asset/signal/digest。
	if err := d.SetSetting(SettingHoneypotAlertEnabled, "true"); err != nil {
		t.Fatal(err)
	}
	dec, err := d.RecordTaskTargetHoneypotSignal(TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "maze_consistency", Confidence: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Risk == nil || dec.Risk.Status != TTHStatusSuspected {
		t.Fatalf("expected suspected risk, got %+v", dec.Risk)
	}
	var snapRaw []byte
	if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE kind=$1 ORDER BY id DESC LIMIT 1`,
		notify.EventHoneypotAlert).Scan(&snapRaw); err != nil {
		t.Fatalf("honeypot_alert event missing: %v", err)
	}
	var snap notify.Snapshot
	if err := json.Unmarshal(snapRaw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.TaskID != taskID || snap.Name != "maze_consistency" || snap.Severity != "high" {
		t.Fatalf("unexpected snapshot task/signal/severity: %+v", snap)
	}
	if len(snap.AssetIDs) != 1 || snap.AssetIDs[0] != assetID {
		t.Fatalf("snapshot asset_ids = %v, want [%d]", snap.AssetIDs, assetID)
	}
	if !strings.Contains(snap.Summary, "p3edigest1") {
		t.Fatalf("snapshot summary must carry evidence digest: %q", snap.Summary)
	}
	// 事件体落在 notification_events.finding_id=0（非漏洞事实）。
	var fid int64
	if err := d.QueryRow(`SELECT finding_id FROM notification_events WHERE kind=$1 ORDER BY id DESC LIMIT 1`,
		notify.EventHoneypotAlert).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	if fid != 0 {
		t.Fatalf("honeypot_alert finding_id must be 0, got %d", fid)
	}

	// 渠道 fan-out：登记事件 → 投递出现（验收线①）。
	ch := &NotificationChannel{
		Name:       "测试渠道-honeypot-alert",
		Kind:       notify.KindDingTalk,
		Mode:       NotifyModeRealtime,
		Config:     json.RawMessage(`{"webhook":"https://example.com/hook"}`),
		Filter:     json.RawMessage(`{}`),
		RatePerMin: 100,
	}
	chID, err := d.SaveNotificationChannel(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_channels WHERE id=$1`, chID) })
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries d
		JOIN notification_events e ON e.id=d.event_id
		WHERE e.kind=$1 AND d.channel_id=$2`, notify.EventHoneypotAlert, chID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("expected ≥1 delivery for honeypot_alert event, got %d", n)
	}

	// 幂等重放（同端点同信号同置信度，Changed=false）→ 不追加事件。
	if _, err := d.RecordTaskTargetHoneypotSignal(TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 8080, Scheme: "http",
		Source: "detector", Signal: "maze_consistency", Confidence: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE kind=$1`, notify.EventHoneypotAlert).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("idempotent replay must not add events, got %d (want 1)", n)
	}
}
