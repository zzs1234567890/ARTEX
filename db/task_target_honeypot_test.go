package db

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// --- 纯逻辑测试（无 PG）：佐证判定 / 精确规则生成 / host 归一化 ---

// TestCorroboratesTTHSignal §37.1 防误杀核心：detector+worker 跨意图独立观测、
// 权重和 ≥3 才允许自动升级。逐条断言反例。
func TestCorroboratesTTHSignal(t *testing.T) {
	intentA, intentB := int64(101), int64(202)
	base := TaskTargetHoneypotInput{
		TaskID: 1, AssetID: 7, Port: 8080, Scheme: "http",
		Signal: "interaction_trap", Confidence: "medium",
	}
	prev := func(src, sig, conf string, intent int64) *TaskTargetHoneypot {
		var ip *int64
		if intent > 0 {
			ip = &intent
		}
		return &TaskTargetHoneypot{
			TaskID: 1, AssetID: 7, TargetPort: 8080, TargetScheme: "http",
			Source: src, Signal: sig, Confidence: conf,
			Status: TTHStatusSuspected, IntentID: ip,
		}
	}

	// 正例：detector(medium=2) + worker(medium=2)，不同意图 → 佐证成立。
	cur := base
	cur.Source, cur.IntentID = "worker", intentB
	if !CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "medium", intentA), cur) {
		t.Fatal("detector+worker across intents with weight 4 must corroborate")
	}

	// 反例：同一意图。
	same := cur
	same.IntentID = intentA
	if CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "medium", intentA), same) {
		t.Fatal("same-intent observation must NOT corroborate")
	}

	// 反例：同源（两个 detector）。
	dualDet := base
	dualDet.Source, dualDet.IntentID = "detector", intentB
	if CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "high", intentA), dualDet) {
		t.Fatal("two detector observations must NOT corroborate")
	}

	// 反例：权重和 <3（low+low=2）。
	lowWorker := base
	lowWorker.Source, lowWorker.Confidence, lowWorker.IntentID = "worker", "low", intentB
	if CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "low", intentA), lowWorker) {
		t.Fatal("weight sum 2 must NOT corroborate")
	}

	// 正例：权重和 =3 边界（low+medium）。
	medWorker := base
	medWorker.Source, medWorker.Confidence, medWorker.IntentID = "worker", "medium", intentB
	if !CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "low", intentA), medWorker) {
		t.Fatal("weight sum 3 must corroborate (boundary)")
	}

	// 反例：service_observation 不参与佐证（纯观测不触发处置）。
	if CorroboratesTTHSignal(prev("detector", "service_observation", "high", intentA), cur) {
		t.Fatal("service_observation must NOT corroborate")
	}

	// 反例：worker 无意图归属不得佐证（独立性无法核验）。
	noIntent := cur
	noIntent.IntentID = 0
	if CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "high", 0), noIntent) {
		t.Fatal("worker signal without intent must NOT corroborate")
	}

	// 反例：已处置行不再佐证。
	avoided := prev("detector", "deception_fingerprint", "high", intentA)
	avoided.Status = TTHStatusAvoided
	if CorroboratesTTHSignal(avoided, cur) {
		t.Fatal("already-contained row must NOT corroborate again")
	}

	// 反例：端点不同（端口不一致）。
	otherPort := cur
	otherPort.Port = 9090
	if CorroboratesTTHSignal(prev("detector", "deception_fingerprint", "high", intentA), otherPort) {
		t.Fatal("different endpoint must NOT corroborate")
	}
}

// TestTTHExactRule 端点精确规则生成：url>domain>ip 优先级、IP 归一化、
// IPv6 JoinHostPort、非法输入报错（触发整笔回滚）。
func TestTTHExactRule(t *testing.T) {
	cases := []struct {
		name            string
		url, domain, ip string
		port            int
		scheme          string
		want            string
		wantErr         bool
	}{
		{"url wins", "https://Trap.Example.com./admin", "fallback.dom", "1.2.3.4", 8080, "http", "http://trap.example.com:8080", false},
		{"domain fallback", "", "Fallback.DOM.", "1.2.3.4", 443, "https", "https://fallback.dom:443", false},
		{"ip normalized", "", "", "1.2.3.4", 80, "tcp", "tcp://1.2.3.4:80", false},
		{"ipv6 join", "", "", "fe80::1", 80, "http", "http://[fe80::1]:80", false},
		{"no host", "", "", "", 80, "http", "", true},
		{"port 0", "http://x.com", "", "", 0, "http", "", true},
		{"bad scheme", "http://x.com", "", "", 80, "ftp", "", true},
	}
	for _, tc := range cases {
		kind, got, err := tthExactRule(tc.url, tc.domain, tc.ip, tc.port, tc.scheme)
		if tc.wantErr {
			if err == nil || !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
				t.Fatalf("%s: want error, got kind=%s pattern=%q err=%v", tc.name, kind, got, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if kind != "exact_url" || got != tc.want {
			t.Fatalf("%s: got %s/%q want exact_url/%q", tc.name, kind, got, tc.want)
		}
	}
}

// TestTTHHostKey host 归一化：大小写、尾点、取值优先级。
func TestTTHHostKey(t *testing.T) {
	if got := tthHostKey("http://A.B.COM./x", "", ""); got != "a.b.com" {
		t.Fatalf("url host = %q", got)
	}
	if got := tthHostKey("", "D.EF.", "1.2.3.4"); got != "d.ef" {
		t.Fatalf("domain host = %q", got)
	}
	if got := tthHostKey("", "", "1.2.3.4"); got != "1.2.3.4" {
		t.Fatalf("ip host = %q", got)
	}
	if got := tthHostKey("", "", ""); got != "" {
		t.Fatalf("empty = %q", got)
	}
}

// --- PG 集成测试 ---

// tthSetup 建一个真实任务 + 探索树 intent 节点 + 一个带 url 的资产，
// 全部数据挂同一个清理闭包。
func tthSetup(t *testing.T) (*DB, int64, int64, int64) {
	t.Helper()
	d := testDBHash(t)
	task, err := d.CreateTask("tth 状态机测试", "验证 §37.1 状态机", nil, 0, 0)
	if err != nil {
		t.Skipf("cannot create task (PG unavailable?): %v", err)
	}
	var intentID, assetID int64
	ok := false
	defer func() {
		if !ok {
			// 建数据半途失败也要清。
			_, _ = d.Exec(`DELETE FROM task_target_honeypots WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
			_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
			if assetID != 0 {
				_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
			}
		}
	}()
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent','{"title":"tth test intent"}'::jsonb) RETURNING id`,
		task.ExplorationID).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type,url,domain,ip,task_ids,last_seen)
		VALUES ('service','http://tth-hp-test.invalid:8080/','tth-hp-test.invalid','10.9.8.7',ARRAY[$1]::bigint[],$2)
		RETURNING id`, task.ID, time.Now()).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	ok = true
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_target_honeypots WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		_ = d.Close()
	})
	return d, task.ID, assetID, intentID
}

// TestTTHLifecyclePG 全生命周期：登记 → 事务化规避 → 隔离 → 解除 → 复活。
// 同时断言：规则真实插入 task_intercept_rules、v8-H 链覆盖处置审计。
func TestTTHLifecyclePG(t *testing.T) {
	d, taskID, assetID, intentID := tthSetup(t)

	in := TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, IntentID: intentID,
		Port: 8080, Scheme: "http",
		Source: "operator", Signal: "operator_review", Confidence: "high",
	}

	// 1) 登记信号 → suspected。
	dec, err := d.RecordTaskTargetHoneypotSignal(in)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Risk.Status != TTHStatusSuspected || !dec.Changed {
		t.Fatalf("first record: status=%s changed=%v", dec.Risk.Status, dec.Changed)
	}
	riskID := dec.Risk.ID

	// 2) 事务化规避：exact_url 规则 + 状态翻转 + v8-H 审计原子提交。
	res, err := d.RecordAndContainTaskTargetHoneypot(in, false, "测试规避")
	if err != nil {
		t.Fatal(err)
	}
	if res.Risk.Status != TTHStatusAvoided || res.Risk.BlockRuleID == nil {
		t.Fatalf("contain: status=%s rule=%v", res.Risk.Status, res.Risk.BlockRuleID)
	}
	var enabled bool
	var pattern string
	if err := d.QueryRow(`SELECT enabled, pattern FROM task_intercept_rules
		WHERE id=$1 AND task_id=$2`, *res.Risk.BlockRuleID, taskID).
		Scan(&enabled, &pattern); err != nil {
		t.Fatal(err)
	}
	if !enabled || pattern != "http://tth-hp-test.invalid:8080" {
		t.Fatalf("rule enabled=%v pattern=%q", enabled, pattern)
	}
	// v8-H：处置审计行存在且链完好（task_id 列是 TEXT，参数传字符串）。
	var disposalCount int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_pending
		WHERE task_id=$1 AND tool_name='honeypot_disposal'`,
		fmt.Sprintf("%d", taskID)).
		Scan(&disposalCount); err != nil {
		t.Fatal(err)
	}
	if disposalCount != 1 {
		t.Fatalf("disposal audit rows=%d want 1", disposalCount)
	}
	if _, broken, err := d.VerifyInterceptChain(); err != nil || len(broken) != 0 {
		t.Fatalf("chain verify: broken=%v err=%v", broken, err)
	}

	// 3) UPSERT 保护：已处置行不被新信号改写。
	in2 := in
	in2.Source, in2.Signal, in2.Confidence = "worker", "interaction_trap", "low"
	dec2, err := d.RecordTaskTargetHoneypotSignal(in2)
	if err != nil {
		t.Fatal(err)
	}
	if dec2.Risk.Source != "operator" || dec2.Risk.Signal != "operator_review" {
		t.Fatalf("disposed row was overwritten: source=%s signal=%s", dec2.Risk.Source, dec2.Risk.Signal)
	}

	// 4) 隔离：复用已有规则（不插新规则）+ 规则保持启用。
	res2, err := d.IsolateTaskTargetHoneypot(taskID, riskID, "升级隔离")
	if err != nil {
		t.Fatal(err)
	}
	if res2.Risk.Status != TTHStatusIsolated {
		t.Fatalf("isolate status=%s", res2.Risk.Status)
	}
	if err := d.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`,
		*res2.Risk.BlockRuleID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("isolated rule must stay enabled")
	}

	// 5) Resolve：只禁自身规则。
	if _, err := d.ResolveTaskTargetHoneypot(taskID, riskID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`,
		*res2.Risk.BlockRuleID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("resolved rule must be disabled")
	}

	// 6) 复活：resolved 行收到新信号 → 回 suspected，处置字段清空。
	in3 := in
	in3.Confidence = "medium"
	dec3, err := d.RecordTaskTargetHoneypotSignal(in3)
	if err != nil {
		t.Fatal(err)
	}
	if dec3.Risk.Status != TTHStatusSuspected || dec3.Risk.BlockRuleID != nil {
		t.Fatalf("revive: status=%s rule=%v", dec3.Risk.Status, dec3.Risk.BlockRuleID)
	}
}

// TestTTHRollbackPG 无精确 host 的资产：止损事务必须整笔回滚——
// 不留风险行、不留规则行（§37.1 "不留看似已止损的记录"）。
func TestTTHRollbackPG(t *testing.T) {
	d, taskID, _, _ := tthSetup(t)

	// 无 url/domain/ip 的资产 → 生成不了 exact_url。
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,task_ids,last_seen)
		VALUES ('app',ARRAY[$1]::bigint[],$2) RETURNING id`, taskID, time.Now()).
		Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	_, err := d.RecordAndContainTaskTargetHoneypot(TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, Port: 80, Scheme: "http",
		Source: "operator", Signal: "operator_review", Confidence: "high",
	}, true, "测试回滚")
	if !errors.Is(err, ErrTaskTargetHoneypotInvalid) {
		t.Fatalf("want ErrTaskTargetHoneypotInvalid, got %v", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_target_honeypots
		WHERE task_id=$1 AND asset_id=$2`, taskID, assetID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("rollback failed: %d risk rows survived", n)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_intercept_rules
		WHERE task_id=$1 AND kind='exact_url'`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("rollback failed: %d rules survived", n)
	}
}

// TestTTHCorroborationGatePG 佐证门槛在真实事务路径上的行为：
// 同意图不佐证；不同意图 + 权重达标佐证。
func TestTTHCorroborationGatePG(t *testing.T) {
	d, taskID, assetID, intentA := tthSetup(t)

	// 第二个不同意图。
	var explorationID, intentB int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).
		Scan(&explorationID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent','{"title":"intent b"}'::jsonb) RETURNING id`,
		explorationID).Scan(&intentB); err != nil {
		t.Fatal(err)
	}

	// detector 登记（管道信号，无意图）→ suspected。
	det := TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, IntentID: 0,
		Port: 8080, Scheme: "http",
		Source: "detector", Signal: "deception_fingerprint", Confidence: "medium",
	}
	if _, err := d.RecordTaskTargetHoneypotSignal(det); err != nil {
		t.Fatal(err)
	}

	// 场景 1：把 detector 行的意图改成 intentA（模拟非独立同源观测），
	// worker 同意图上报 → 不佐证。
	if _, err := d.Exec(`UPDATE task_target_honeypots SET intent_id=$2
		WHERE task_id=$1`, taskID, intentA); err != nil {
		t.Fatal(err)
	}
	wSame := TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, IntentID: intentA,
		Port: 8080, Scheme: "http",
		Source: "worker", Signal: "interaction_trap", Confidence: "medium",
	}
	dec, err := d.RecordTaskTargetHoneypotSignal(wSame)
	if err != nil {
		t.Fatal(err)
	}
	if dec.EndpointCorroborated {
		t.Fatal("same-intent worker observation must NOT corroborate")
	}

	// 场景 2：把行恢复为 detector 信号（场景 1 的 worker 上报已按 UPSERT 语义
	// 覆写了信号字段），挂到 intentB（跨意图独立），worker 重报 → 佐证。
	if _, err := d.Exec(`UPDATE task_target_honeypots
		SET intent_id=$2, source='detector', signal='deception_fingerprint', confidence='medium'
		WHERE task_id=$1`, taskID, intentB); err != nil {
		t.Fatal(err)
	}
	dec2, err := d.RecordTaskTargetHoneypotSignal(wSame)
	if err != nil {
		t.Fatal(err)
	}
	if !dec2.EndpointCorroborated {
		t.Fatalf("cross-intent worker observation must corroborate, got %+v", dec2)
	}
}

// --- §37.2 离线核验子意图：一次性派发 + 三态裁决 ---

// TestTTHDispatchReviewPG 全闭环：登记 → 合法派发（payload/anchors 校验）→
// 重复派发拒绝 → 错误 intent 裁决拒绝 → inconclusive 保持 suspected 且不重派 →
// confirmed 规避（规则+审计）→ false_positive 关闭（无规则审计）。
func TestTTHDispatchReviewPG(t *testing.T) {
	d, taskID, assetID, intentID := tthSetup(t)

	// 登记 detector low 线索（不触发佐证）。
	dec, err := d.RecordTaskTargetHoneypotSignal(TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, IntentID: intentID,
		Port: 8080, Scheme: "http",
		Source: "detector", Signal: "deception_fingerprint", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	riskID := dec.Risk.ID
	if !TTHAutoVerifyEligible(dec.Risk) {
		t.Fatal("suspected low deception_fingerprint must be auto_verify eligible")
	}

	// 非法派发 1：核验意图 payload 缺 target_honeypot_risk_id。
	var badIntent int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent','{"summary":"bad"}'::jsonb) RETURNING id`,
		d.explorationIDOf(taskID)).Scan(&badIntent); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DispatchTaskTargetHoneypotVerification(taskID, riskID, badIntent); err == nil {
		t.Fatal("dispatch without payload marker must be rejected")
	}
	_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, badIntent)

	// 非法派发 2：anchors 夹带其他资产。先造第二个资产。
	var otherAsset int64
	if err := d.QueryRow(`INSERT INTO assets(type,url,domain,ip,task_ids,last_seen)
		VALUES ('service','http://other.invalid/','other.invalid','10.9.8.8',ARRAY[$1]::bigint[],$2)
		RETURNING id`, taskID, time.Now()).Scan(&otherAsset); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, otherAsset) }()
	var badAnchors int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent', jsonb_build_object('summary','bad anchors','target_honeypot_risk_id',$2::bigint))
		RETURNING id`, d.explorationIDOf(taskID), riskID).Scan(&badAnchors); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2),($1,$3)`,
		badAnchors, assetID, otherAsset); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DispatchTaskTargetHoneypotVerification(taskID, riskID, badAnchors); err == nil {
		t.Fatal("dispatch with foreign anchors must be rejected")
	}
	_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, badAnchors)

	// 合法派发：payload 带 risk_id、anchors 只含线索资产。
	var verIntent int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent', jsonb_build_object('summary','离线核验蜜罐线索','target_honeypot_risk_id',$2::bigint))
		RETURNING id`, d.explorationIDOf(taskID), riskID).Scan(&verIntent); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`,
		verIntent, assetID); err != nil {
		t.Fatal(err)
	}
	risk, err := d.DispatchTaskTargetHoneypotVerification(taskID, riskID, verIntent)
	if err != nil {
		t.Fatal(err)
	}
	if risk.VerificationIntentID == nil || *risk.VerificationIntentID != verIntent {
		t.Fatalf("verification_intent_id = %v, want %d", risk.VerificationIntentID, verIntent)
	}
	// 重复派发拒绝（一次性）。
	if _, err := d.DispatchTaskTargetHoneypotVerification(taskID, riskID, verIntent); err == nil {
		t.Fatal("second dispatch must be rejected (one-shot)")
	}

	// 裁决前置：错误的 verification_intent_id 拒绝。
	if _, err := d.ReviewTaskTargetHoneypot(taskID, riskID, verIntent+99999, "confirmed"); err == nil {
		t.Fatal("review with foreign verification intent must be rejected")
	}

	// inconclusive：保持 suspected + 留痕，且 auto_verify 变 false（已派发）。
	risk, err = d.ReviewTaskTargetHoneypot(taskID, riskID, verIntent, "inconclusive")
	if err != nil {
		t.Fatal(err)
	}
	if risk.Status != TTHStatusSuspected || risk.ReviewVerdict != "inconclusive" {
		t.Fatalf("after inconclusive: status=%s verdict=%s, want suspected/inconclusive", risk.Status, risk.ReviewVerdict)
	}
	if TTHAutoVerifyEligible(risk) {
		t.Fatal("dispatched risk must not be auto_verify eligible again")
	}

	// confirmed：精确端点规避（规则+状态+审计同事务）。
	risk, err = d.ReviewTaskTargetHoneypot(taskID, riskID, verIntent, "confirmed")
	if err != nil {
		t.Fatal(err)
	}
	if risk.Status != TTHStatusAvoided || risk.BlockRuleID == nil {
		t.Fatalf("after confirmed: status=%s rule=%v, want avoided with rule", risk.Status, risk.BlockRuleID)
	}
	var ruleEnabled bool
	if err := d.QueryRow(`SELECT enabled FROM task_intercept_rules WHERE id=$1`,
		*risk.BlockRuleID).Scan(&ruleEnabled); err != nil || !ruleEnabled {
		t.Fatalf("block rule must exist and be enabled (err=%v enabled=%v)", err, ruleEnabled)
	}
	var disposalCount int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_pending
		WHERE task_id=$1 AND tool_name='honeypot_disposal'`, strconv.FormatInt(taskID, 10)).
		Scan(&disposalCount); err != nil {
		t.Fatal(err)
	}
	if disposalCount < 1 {
		t.Fatal("confirmed review must stamp disposal audit")
	}
	if _, broken, err := d.VerifyInterceptChain(); err != nil || len(broken) != 0 {
		t.Fatalf("v8-H chain must verify after disposal (broken=%v err=%v)", broken, err)
	}

	// false_positive：另一条线索走关闭路径（无规则、有审计）。
	dec2, err := d.RecordTaskTargetHoneypotSignal(TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: assetID, IntentID: intentID,
		Port: 8443, Scheme: "https",
		Source: "worker", Signal: "inconsistent_service", Confidence: "low",
	})
	if err != nil {
		t.Fatal(err)
	}
	var verIntent2 int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload)
		VALUES ($1,'intent', jsonb_build_object('summary','v2','target_honeypot_risk_id',$2::bigint))
		RETURNING id`, d.explorationIDOf(taskID), dec2.Risk.ID).Scan(&verIntent2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`,
		verIntent2, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DispatchTaskTargetHoneypotVerification(taskID, dec2.Risk.ID, verIntent2); err != nil {
		t.Fatal(err)
	}
	risk2, err := d.ReviewTaskTargetHoneypot(taskID, dec2.Risk.ID, verIntent2, "false_positive")
	if err != nil {
		t.Fatal(err)
	}
	if risk2.Status != TTHStatusResolved || risk2.ReviewVerdict != "false_positive" {
		t.Fatalf("after false_positive: status=%s verdict=%s", risk2.Status, risk2.ReviewVerdict)
	}
	if risk2.BlockRuleID != nil {
		t.Fatal("false_positive must not create a block rule")
	}
}

// explorationIDOf 取任务对应的探索图 id（测试辅助）。
func (d *DB) explorationIDOf(taskID int64) int64 {
	var expID int64
	_ = d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	return expID
}
