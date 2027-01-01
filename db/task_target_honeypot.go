package db

// §37.1 (反蜜罐 v10)：任务级目标蜜罐风险状态机 + 事务化精确止损。
//
// 设计移植自 ARTEX-Pro 的 db/task_target_honeypot.go（源码级精读，规划 §37.1），
// 按我们的环境裁剪：无 probe 字段、无端口授权表、无 LLM 评估层（§37.2 再接）。
//
// 核心纪律（每条都有对应实现）：
//   - 状态机 suspected → avoided → isolated → resolved；resolved 收到新信号
//     复活回 suspected（Pro 同款），低置信信号不得改写已处置行。
//   - 止损规则（exact_url 块规则插 task_intercept_rules）与状态翻转在**同一
//     事务**内提交；生成不了精确规则则报错整笔回滚——不留"看似已止损"的
//     空记录（RecordAndContainTaskTargetHoneypot 的事务边界就是为这个）。
//   - 自动升级防误杀：需 detector+worker 来自**不同意图**的独立观测，置信度
//     权重和 ≥3（CorroboratesTaskTargetHoneypotSignal）；资产簇佐证需同主机
//     ≥3 端点 ≥3 端口 ≥2 类信号（assetClusterCorroborated）。
//   - 处置审计纳入 v8-H 哈希链：containment 事务内直接 stampInterceptHash
//     写一条 tool_name='honeypot_disposal' 的已决行（我们独有增强，Pro 没有）。
//   - Resolve 只禁用自身规则，刻意不复活被阻断的 intent——不隐式重启
//     高风险工作。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// 状态机四态。
const (
	TTHStatusSuspected = "suspected"
	TTHStatusAvoided   = "avoided"
	TTHStatusIsolated  = "isolated"
	TTHStatusResolved  = "resolved"
)

var (
	ErrTaskTargetHoneypotInvalid  = errors.New("invalid task target honeypot")
	ErrTaskTargetHoneypotNotFound = errors.New("task target honeypot not found")
)

// SettingHoneypotAlertEnabled 是 §41.15 P3-E 蜜罐告警联动的 settings 键。
// 默认关（批判⑥：蜜罐线索可能批量产生，默认开会刷屏）；server 侧经
// PUT /api/settings 暴露同名 JSON 字段，改完即时生效（每次登记现读）。
const SettingHoneypotAlertEnabled = "honeypot_alert_enabled"

// honeypotAlertEnabled 读取告警联动开关（未设置/非真值一律 false）。
func honeypotAlertEnabled(d *DB) bool {
	if d == nil {
		return false
	}
	v, ok, err := d.GetSetting(SettingHoneypotAlertEnabled)
	if err != nil || !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "on", "yes":
		return true
	}
	return false
}

// tthMazeDigest best-effort 读资产的迷宫证据 digest（形状或拓扑，任一非空），
// 供告警事件体携带。读失败/不存在返回空串，不阻断登记事务。
func tthMazeDigest(q interface{ QueryRow(string, ...any) *sql.Row }, assetID int64) string {
	var shape, topo sql.NullString
	if err := q.QueryRow(`
		SELECT COALESCE(extra->'honeypot_maze'->>'digest',''),
		       COALESCE(extra->'honeypot_maze'->'topology'->>'digest','')
		FROM assets WHERE id=$1`, assetID).Scan(&shape, &topo); err != nil {
		return ""
	}
	if shape.Valid && shape.String != "" {
		return shape.String
	}
	if topo.Valid {
		return topo.String
	}
	return ""
}

// 置信度权重：佐证升级的门槛是权重和 ≥3（§37.1）。
func targetHoneypotEvidenceWeight(confidence string) int {
	switch confidence {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// 资产簇佐证门槛：同主机 ≥3 端点 ≥3 端口 ≥2 类信号；或同主机 ≥2 个端口出现
// 高危信号（interaction_trap / malicious_file_delivery）。
const (
	minTTHClusterEndpoints = 3
	minTTHClusterPorts     = 3
	minTTHClusterSignals   = 2
	minTTHHighTrapPorts    = 2
)

// TaskTargetHoneypot 是一条任务私有的蜜罐风险评估。刻意只存固定分类标签；
// 目标响应内容与命令输出属于既有 evidence 流，绝不进这张表（不给执行控制
// 开旁路侧信道——Pro 原注释纪律，照搬）。
type TaskTargetHoneypot struct {
	ID                  int64      `json:"id"`
	TaskID              int64      `json:"task_id"`
	AssetID             int64      `json:"asset_id"`
	IntentID            *int64     `json:"intent_id,omitempty"`
	TargetPort          int        `json:"target_port"`
	TargetScheme        string     `json:"target_scheme"`
	ApplicationProtocol string     `json:"application_protocol,omitempty"`
	Source              string     `json:"source"`
	Signal              string     `json:"signal"`
	Confidence          string     `json:"confidence"`
	Status              string     `json:"status"`
	VerificationBasis   string     `json:"verification_basis,omitempty"`
	BlockRuleID         *int64     `json:"block_rule_id,omitempty"`
	// §37.2 离线核验闭环：planner 派发的唯一一次核验子意图与三态裁决留痕。
	VerificationIntentID *int64     `json:"verification_intent_id,omitempty"`
	VerificationAt       *time.Time `json:"verification_at,omitempty"`
	ReviewedAt           *time.Time `json:"reviewed_at,omitempty"`
	ReviewVerdict        string     `json:"review_verdict,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
	AvoidedAt           *time.Time `json:"avoided_at,omitempty"`
	IsolatedAt          *time.Time `json:"isolated_at,omitempty"`
	ResolvedAt          *time.Time `json:"resolved_at,omitempty"`
}

// TaskTargetHoneypotInput 只接受固定标签和精确服务端点。调用方不得传原始
// 目标内容——该记录会出现在任务详情里。
type TaskTargetHoneypotInput struct {
	TaskID              int64
	AssetID             int64
	IntentID            int64 // 0 = 无意图归属（detector 管道信号）
	Port                int
	Scheme              string
	ApplicationProtocol string
	Source              string // operator / detector / worker
	Signal              string
	Confidence          string // low / medium / high
}

// TaskTargetHoneypotSignalDecision 把端点佐证与资产簇佐证分开返回，
// 让每次自动止损都能带着它的实际依据被审计。
type TaskTargetHoneypotSignalDecision struct {
	EndpointCorroborated     bool
	AssetClusterCorroborated bool
	Changed                  bool
	Risk                     *TaskTargetHoneypot
}

// TaskTargetHoneypotIsolation 描述一次端点级规避/隔离的结果。
type TaskTargetHoneypotIsolation struct {
	Risk             *TaskTargetHoneypot
	AvoidanceApplied bool
}

const tthCols = `id, task_id, asset_id, intent_id, target_port, target_scheme,
	application_protocol, source, signal, confidence, status, verification_basis,
	block_rule_id, verification_intent_id, verification_at, reviewed_at, review_verdict,
	created_at, updated_at, avoided_at, isolated_at, resolved_at`

func scanTTH(row interface{ Scan(...any) error }) (*TaskTargetHoneypot, error) {
	var r TaskTargetHoneypot
	var intentID, blockRuleID, verIntentID sql.NullInt64
	var avoidedAt, isolatedAt, resolvedAt, verAt, reviewedAt sql.NullTime
	var reviewVerdict sql.NullString
	err := row.Scan(&r.ID, &r.TaskID, &r.AssetID, &intentID, &r.TargetPort, &r.TargetScheme,
		&r.ApplicationProtocol, &r.Source, &r.Signal, &r.Confidence, &r.Status, &r.VerificationBasis,
		&blockRuleID, &verIntentID, &verAt, &reviewedAt, &reviewVerdict,
		&r.CreatedAt, &r.UpdatedAt, &avoidedAt, &isolatedAt, &resolvedAt)
	if err != nil {
		return nil, err
	}
	if intentID.Valid {
		v := intentID.Int64
		r.IntentID = &v
	}
	if blockRuleID.Valid {
		v := blockRuleID.Int64
		r.BlockRuleID = &v
	}
	if verIntentID.Valid {
		v := verIntentID.Int64
		r.VerificationIntentID = &v
	}
	if verAt.Valid {
		v := verAt.Time
		r.VerificationAt = &v
	}
	if reviewedAt.Valid {
		v := reviewedAt.Time
		r.ReviewedAt = &v
	}
	r.ReviewVerdict = reviewVerdict.String
	if avoidedAt.Valid {
		v := avoidedAt.Time
		r.AvoidedAt = &v
	}
	if isolatedAt.Valid {
		v := isolatedAt.Time
		r.IsolatedAt = &v
	}
	if resolvedAt.Valid {
		v := resolvedAt.Time
		r.ResolvedAt = &v
	}
	return &r, nil
}

func validTTHSource(v string) bool {
	return v == "operator" || v == "detector" || v == "worker"
}

func validTTHSignal(v string) bool {
	switch v {
	case "operator_review", "deception_fingerprint", "interaction_trap",
		"malicious_file_delivery", "inconsistent_service", "corroborated_behavior",
		"service_observation", "maze_consistency", "excessive_ease", "maze_topology":
		return true
	}
	return false
}

func validTTHConfidence(v string) bool {
	return v == "low" || v == "medium" || v == "high"
}

func normalizeTTHInput(in TaskTargetHoneypotInput) (TaskTargetHoneypotInput, error) {
	in.Scheme = strings.ToLower(strings.TrimSpace(in.Scheme))
	switch in.Scheme {
	case "http", "https", "tcp":
	default:
		return in, fmt.Errorf("%w: target_scheme must be http/https/tcp", ErrTaskTargetHoneypotInvalid)
	}
	if in.Port < 1 || in.Port > 65535 {
		return in, fmt.Errorf("%w: target_port out of range", ErrTaskTargetHoneypotInvalid)
	}
	if in.TaskID <= 0 || in.AssetID <= 0 {
		return in, fmt.Errorf("%w: task_id and asset_id are required", ErrTaskTargetHoneypotInvalid)
	}
	if !validTTHSource(in.Source) {
		return in, fmt.Errorf("%w: invalid source", ErrTaskTargetHoneypotInvalid)
	}
	if !validTTHSignal(in.Signal) {
		return in, fmt.Errorf("%w: invalid signal", ErrTaskTargetHoneypotInvalid)
	}
	if !validTTHConfidence(in.Confidence) {
		return in, fmt.Errorf("%w: invalid confidence", ErrTaskTargetHoneypotInvalid)
	}
	// §40/§41 信号来源纪律（db 层强制，不靠 prompt）：
	//   - maze_consistency / maze_topology 只能由自动扫描器（detector）登记；
	//   - excessive_ease 只能由 worker/planner(operator) 观测上报，且 ≤medium。
	switch in.Signal {
	case "maze_consistency", "maze_topology":
		if in.Source != "detector" {
			return in, fmt.Errorf("%w: %s only accepts detector source", ErrTaskTargetHoneypotInvalid, in.Signal)
		}
	case "excessive_ease":
		if in.Source != "worker" && in.Source != "operator" {
			return in, fmt.Errorf("%w: excessive_ease only accepts worker or operator source", ErrTaskTargetHoneypotInvalid)
		}
		if in.Confidence == "high" {
			return in, fmt.Errorf("%w: excessive_ease confidence must be low or medium", ErrTaskTargetHoneypotInvalid)
		}
	}
	return in, nil
}

// tthHostKey 归一化资产的主机标识（url > domain > ip），用于同主机簇佐证
// 与 advisory 锁。空兜底 "asset:<id>" 保证锁粒度不塌缩。
func tthHostKey(assetURL, domain, ip string) string {
	host := ""
	if parsed, err := url.Parse(strings.TrimSpace(assetURL)); err == nil {
		host = strings.TrimSpace(parsed.Hostname())
	}
	if host == "" {
		host = strings.TrimSpace(domain)
	}
	if host == "" {
		host = strings.TrimSpace(ip)
	}
	if host == "" {
		return ""
	}
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		host = parsedIP.String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	return host
}

// tthAssetHostKey 从事务内取资产的 hostKey（校验任务-资产归属同时完成）。
func tthAssetHostKey(tx *sql.Tx, taskID, assetID int64) (string, error) {
	var assetURL, domain, ip string
	err := tx.QueryRow(`
		SELECT COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM tasks task
		JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID, assetID).
		Scan(&assetURL, &domain, &ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: task or task asset does not exist", ErrTaskTargetHoneypotNotFound)
	}
	if err != nil {
		return "", err
	}
	if hk := tthHostKey(assetURL, domain, ip); hk != "" {
		return hk, nil
	}
	return fmt.Sprintf("asset:%d", assetID), nil
}

// CorroboratesTaskTargetHoneypotSignal 要求 detector 与 worker 的独立观测
// 来自不同意图、权重和 ≥3 才允许自动升级——单一静态响应永远不足以处置一个
// 端点（§37.1 防误杀核心）。
//
// 与 Pro 的差异：我们的 detector 信号来自全局富化管道（enrich），天然不带
// 意图归属（intent_id=NULL）。detector 侧意图为空时仍允许佐证——独立性由
// "静态签名扫描 vs worker 实时观测"这一来源差异保证；worker 侧意图必填。
// 两边意图都已设置时，必须不同意图。
func CorroboratesTTHSignal(previous *TaskTargetHoneypot, current TaskTargetHoneypotInput) bool {
	if previous == nil || previous.Status != TTHStatusSuspected ||
		previous.Source == current.Source || previous.Signal == current.Signal ||
		previous.Signal == "service_observation" || current.Signal == "service_observation" {
		return false
	}
	if !((previous.Source == "detector" && current.Source == "worker") ||
		(previous.Source == "worker" && current.Source == "detector")) {
		return false
	}
	// worker 观测必须挂意图；detector 管道信号允许无意图（见函数注释）。
	if current.Source == "worker" && current.IntentID <= 0 {
		return false
	}
	if previous.IntentID != nil && current.IntentID > 0 && *previous.IntentID == current.IntentID {
		return false
	}
	if previous.AssetID != current.AssetID || previous.TargetPort != current.Port ||
		previous.TargetScheme != current.Scheme {
		return false
	}
	return targetHoneypotEvidenceWeight(previous.Confidence)+targetHoneypotEvidenceWeight(current.Confidence) >= 3
}

// recordTTH 在给定 queryer（*DB 或 *sql.Tx）上做 UPSERT：
//   - 已处置行（avoided/isolated）：不改写信号字段（低置信不降级已处置行）
//   - resolved 行：新信号复活回 suspected，清空处置字段
//   - suspected 行：更新信号字段
//
// 无变化时 DO UPDATE 的 WHERE 不命中 → 返回既有行（signalChanged=false）。
func recordTTH(q interface {
	QueryRow(string, ...any) *sql.Row
}, in TaskTargetHoneypotInput) (*TaskTargetHoneypot, error) {
	// intent 归属校验：必须属于该任务探索树的 intent 节点。
	if in.IntentID > 0 {
		var n int
		if err := q.QueryRow(`
			SELECT count(*) FROM tasks task
			JOIN exploration_nodes node ON node.id=$2
			  AND node.exploration_id=task.exploration_id AND node.kind='intent'
			WHERE task.id=$1 AND task.deleted_at IS NULL`,
			in.TaskID, in.IntentID).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("%w: intent does not belong to this task's exploration", ErrTaskTargetHoneypotInvalid)
		}
	}
	appProto := in.ApplicationProtocol
	risk, err := scanTTH(q.QueryRow(`
		INSERT INTO task_target_honeypots
			(task_id, asset_id, intent_id, source, signal, confidence, target_port, target_scheme, application_protocol)
		VALUES ($1,$2,NULLIF($3,0),$4,$5,$6,$7,$8,$9)
		ON CONFLICT (task_id, asset_id, target_port, target_scheme) DO UPDATE
		SET intent_id = CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
		                     THEN task_target_honeypots.intent_id
		                     ELSE COALESCE(EXCLUDED.intent_id, task_target_honeypots.intent_id) END,
		    source = CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
		                  THEN task_target_honeypots.source ELSE EXCLUDED.source END,
		    signal = CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
		                  THEN task_target_honeypots.signal ELSE EXCLUDED.signal END,
		    confidence = CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
		                      THEN task_target_honeypots.confidence ELSE EXCLUDED.confidence END,
		    application_protocol = COALESCE(NULLIF(EXCLUDED.application_protocol,''), task_target_honeypots.application_protocol),
		    status = CASE WHEN task_target_honeypots.status='resolved' THEN 'suspected'
		                  ELSE task_target_honeypots.status END,
		    block_rule_id = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                         ELSE task_target_honeypots.block_rule_id END,
		    avoided_at = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                      ELSE task_target_honeypots.avoided_at END,
		    isolated_at = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                       ELSE task_target_honeypots.isolated_at END,
		    resolved_at = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                       ELSE task_target_honeypots.resolved_at END,
		    -- §40：复活即一次全新观测——清空上一轮的核验派发/裁决留痕，
		    -- 否则 auto_verify 会因 verification_intent_id 非空而永远为 false。
		    verification_intent_id = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                                  ELSE task_target_honeypots.verification_intent_id END,
		    verification_at = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                           ELSE task_target_honeypots.verification_at END,
		    reviewed_at = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                       ELSE task_target_honeypots.reviewed_at END,
		    review_verdict = CASE WHEN task_target_honeypots.status='resolved' THEN NULL
		                          ELSE task_target_honeypots.review_verdict END
		WHERE task_target_honeypots.status='resolved'
		   OR (task_target_honeypots.status NOT IN ('avoided','isolated') AND (
		      task_target_honeypots.intent_id IS DISTINCT FROM COALESCE(NULLIF(EXCLUDED.intent_id,0), task_target_honeypots.intent_id)
		      OR task_target_honeypots.source IS DISTINCT FROM EXCLUDED.source
		      OR task_target_honeypots.signal IS DISTINCT FROM EXCLUDED.signal
		      OR task_target_honeypots.confidence IS DISTINCT FROM EXCLUDED.confidence
		      OR task_target_honeypots.application_protocol IS DISTINCT FROM COALESCE(NULLIF(EXCLUDED.application_protocol,''), task_target_honeypots.application_protocol)
		   ))
		RETURNING `+tthCols,
		in.TaskID, in.AssetID, in.IntentID, in.Source, in.Signal, in.Confidence,
		in.Port, in.Scheme, appProto))
	if errors.Is(err, sql.ErrNoRows) {
		// 无变化路径：读回既有行。
		return scanTTH(q.QueryRow(`
			SELECT `+tthCols+` FROM task_target_honeypots
			WHERE task_id=$1 AND asset_id=$2 AND target_port=$3 AND target_scheme=$4`,
			in.TaskID, in.AssetID, in.Port, in.Scheme))
	}
	return risk, err
}

// assetClusterCorroborated 同主机资产簇佐证：同 hostKey 下 detector 来源的
// medium 信号 ≥3 端点 ≥3 端口 ≥2 类信号；或高危信号（interaction_trap /
// malicious_file_delivery）≥2 个不同端口。
func assetClusterCorroborated(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID int64, hostKey string) (bool, error) {
	rows, err := q.Query(`
		SELECT risk.asset_id, risk.signal, risk.confidence, risk.target_port, risk.target_scheme,
		       COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE risk.task_id=$1 AND risk.source='detector'
		  AND (
			(risk.confidence='medium' AND risk.status IN ('suspected','avoided')) OR
			(risk.confidence='high' AND risk.signal IN ('interaction_trap','malicious_file_delivery')
			   AND risk.status IN ('suspected','avoided','isolated'))
		  )`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	endpoints := make(map[string]struct{})
	ports := make(map[int]struct{})
	signals := make(map[string]struct{})
	highTrapPorts := make(map[int]struct{})
	for rows.Next() {
		var assetID, port int64
		var signal, confidence, scheme, assetURL, domain, ip string
		if err := rows.Scan(&assetID, &signal, &confidence, &port, &scheme, &assetURL, &domain, &ip); err != nil {
			return false, err
		}
		rowHost := tthHostKey(assetURL, domain, ip)
		if rowHost == "" {
			rowHost = fmt.Sprintf("asset:%d", assetID)
		}
		if rowHost != hostKey {
			continue
		}
		if confidence == "high" && (signal == "interaction_trap" || signal == "malicious_file_delivery") {
			highTrapPorts[int(port)] = struct{}{}
			continue
		}
		endpoints[fmt.Sprintf("%d:%s", port, scheme)] = struct{}{}
		ports[int(port)] = struct{}{}
		signals[signal] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	mediumCluster := len(endpoints) >= minTTHClusterEndpoints &&
		len(ports) >= minTTHClusterPorts &&
		len(signals) >= minTTHClusterSignals
	return mediumCluster || len(highTrapPorts) >= minTTHHighTrapPorts, nil
}

// RecordTaskTargetHoneypotSignal 登记一次观测信号（worker/detector/operator
// 通用入口）。事务内：host advisory 锁串行化同主机并发登记 → 端点行 FOR
// UPDATE → 保护性 UPSERT → 佐证判定。只登记不处置；处置走
// RecordAndContainTaskTargetHoneypot 或 IsolateTaskTargetHoneypot。
func (d *DB) RecordTaskTargetHoneypotSignal(in TaskTargetHoneypotInput) (TaskTargetHoneypotSignalDecision, error) {
	in, err := normalizeTTHInput(in)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	hostKey, err := tthAssetHostKey(tx, in.TaskID, in.AssetID)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	// 同主机锁：同一主机的并发登记串行化，防两个意图同时佐证竞态。
	scope := fmt.Sprintf("task-target-honeypot-host:%d:%s", in.TaskID, hostKey)
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, scope); err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	previous, err := scanTTH(tx.QueryRow(`
		SELECT `+tthCols+` FROM task_target_honeypots
		WHERE task_id=$1 AND asset_id=$2 AND target_port=$3 AND target_scheme=$4
		FOR UPDATE`, in.TaskID, in.AssetID, in.Port, in.Scheme))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		previous = nil
	}
	decision := TaskTargetHoneypotSignalDecision{
		EndpointCorroborated: CorroboratesTTHSignal(previous, in),
	}
	risk, err := recordTTH(tx, in)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	decision.Risk = risk
	decision.Changed = previous == nil ||
		previous.Status != risk.Status ||
		previous.Source != risk.Source || previous.Signal != risk.Signal ||
		previous.Confidence != risk.Confidence
	decision.AssetClusterCorroborated, err = assetClusterCorroborated(tx, in.TaskID, hostKey)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	// §41.15 P3-E 蜜罐告警联动：新登记/有变化且仍为 suspected → 事务内盲插
	// honeypot_alert 事件，复用既有 notification_events fan-out 渠道（批判⑨：
	// 最小闭环，不改投递逻辑）。开关默认关；仅在 Changed 时发——同信号幂等
	// 重放（扫描器 90s 一轮，digest 不变）不产生推送噪音。事件登记失败不影响
	// 线索登记（RecordNotificationEventTx 的保存点语义）。
	if decision.Changed && risk.Status == TTHStatusSuspected && honeypotAlertEnabled(d) {
		snapshot := notify.Snapshot{
			Kind:      notify.EventHoneypotAlert,
			TaskID:    risk.TaskID,
			VulnClass: "honeypot",
			Name:      risk.Signal,
			// Severity 借用置信度语义（low/medium/high），渠道的 min_severity
			// 过滤因此对蜜罐告警同样生效。
			Severity: risk.Confidence,
			AssetIDs: []int64{risk.AssetID},
			Summary: fmt.Sprintf("疑似蜜罐/迷宫线索：信号 %s（来源 %s，置信度 %s）登记于端点 %s:%d/%s",
				risk.Signal, risk.Source, risk.Confidence, hostKey, risk.TargetPort, risk.TargetScheme),
		}
		if dg := tthMazeDigest(tx, risk.AssetID); dg != "" {
			snapshot.Summary += "，证据 digest=" + dg
		}
		RecordNotificationEventTx(context.Background(), tx, notify.EventHoneypotAlert, 0, snapshot)
	}
	if err := tx.Commit(); err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	return decision, nil
}

// tthExactRule 生成端点精确止损规则：exact_url + scheme://host:port。
// host 取 url > domain > ip（IP 归一化），任一环节生成不了就报错——调用方
// 在事务里，报错即整笔回滚（不留"看似已止损"的记录）。
func tthExactRule(assetURL, domain, ip string, port int, scheme string) (kind, pattern string, err error) {
	host := tthHostKey(assetURL, domain, ip)
	if host == "" || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("%w: service endpoint has no exact host and port", ErrTaskTargetHoneypotInvalid)
	}
	switch scheme {
	case "http", "https", "tcp":
	default:
		return "", "", fmt.Errorf("%w: service endpoint scheme is invalid", ErrTaskTargetHoneypotInvalid)
	}
	return "exact_url", scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// containment 事务内的 v8-H 处置审计：写一条已决 intercept_pending 行
// （tool_name='honeypot_disposal'，decision_source='platform-tool'）并在
// **同一事务**内打链哈希——处置动作永远有链上证据，且与规则插入原子。
// 锁序纪律：本函数在 host 锁之后取链锁（host→chain 单向，无死锁环）。
// ruleID 可为 nil（false_positive 平反等无规则处置——§37.2 review 路径）。
func stampTTHDisposalAudit(tx *sql.Tx, ruleID *int64, taskID int64, risk *TaskTargetHoneypot, mode, endpoint, basis string) error {
	input, err := json.Marshal(map[string]any{
		"risk_id":   risk.ID,
		"asset_id":  risk.AssetID,
		"endpoint":  endpoint,
		"mode":      mode,
		"signal":    risk.Signal,
		"source":    risk.Source,
		"basis":     basis,
		"rule_kind": "exact_url",
	})
	if err != nil {
		return err
	}
	reason := "蜜罐处置: " + basis
	taskIDStr := strconv.FormatInt(taskID, 10)
	// 链锁（xact 锁同事务可重入；与 CreateInterceptPending 同款纪律）。
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, interceptChainLockKey); err != nil {
		return err
	}
	var id int64
	var createdAt time.Time
	var storedRaw []byte
	if err := tx.QueryRow(`
INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit)
VALUES ($1, NULL, $2, 'system', 'honeypot_disposal', $3, 'denied', $4, NOW(), $5, NULL)
RETURNING id, created_at, tool_input`,
		ruleID, taskIDStr, input, reason, SourcePlatformTool).
		Scan(&id, &createdAt, &storedRaw); err != nil {
		return err
	}
	return stampInterceptHash(tx, id, ruleID, nil, &taskIDStr,
		"system", "honeypot_disposal", json.RawMessage(storedRaw), reason, createdAt)
}

// containmentTx 是止损事务体（供 RecordAndContain / Isolate 复用）：
//   - 行 FOR UPDATE 防并发处置
//   - suspected → 插精确规则 + 翻状态（规则生成失败 → 报错回滚整笔）
//   - avoided → isolated 复用已有规则（重新启用）
//   - 已 isolated → 幂等返回
//   - resolved → 拒绝（须先人工复核复活）
//
// 末尾同事务写 v8-H 处置审计。
func containmentTx(tx *sql.Tx, taskID, riskID int64, toIsolated bool, basis string) (*TaskTargetHoneypotIsolation, error) {
	risk, err := scanTTH(tx.QueryRow(`
		SELECT `+tthCols+` FROM task_target_honeypots
		WHERE id=$1 AND task_id=$2
		FOR UPDATE`, riskID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
	}
	if err != nil {
		return nil, err
	}
	if risk.Status == TTHStatusResolved {
		return nil, fmt.Errorf("%w: resolved risk must be reviewed again before containment", ErrTaskTargetHoneypotInvalid)
	}
	if risk.Status == TTHStatusIsolated {
		return &TaskTargetHoneypotIsolation{Risk: risk}, nil
	}

	var assetURL, domain, ip string
	if err := tx.QueryRow(`SELECT COALESCE(url,''), COALESCE(domain,''), COALESCE(ip,'')
		FROM assets WHERE id=$1`, risk.AssetID).
		Scan(&assetURL, &domain, &ip); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: task asset does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}

	// avoided → isolated：复用已有规则（重新启用），不插新规则。
	if risk.Status == TTHStatusAvoided {
		if !toIsolated {
			return &TaskTargetHoneypotIsolation{Risk: risk}, nil // 已 avoided，幂等
		}
		if risk.BlockRuleID == nil {
			return nil, fmt.Errorf("%w: avoided risk has no block rule", ErrTaskTargetHoneypotInvalid)
		}
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=true
			WHERE id=$1 AND task_id=$2`, *risk.BlockRuleID, taskID); err != nil {
			return nil, err
		}
		risk, err = scanTTH(tx.QueryRow(`
			UPDATE task_target_honeypots
			SET status='isolated', isolated_at=NOW(), resolved_at=NULL,
			    verification_basis=$3
			WHERE id=$1 AND task_id=$2
			RETURNING `+tthCols, riskID, taskID, basis))
		if err != nil {
			return nil, err
		}
		if err := stampTTHDisposalAudit(tx, risk.BlockRuleID, taskID, risk, "isolate", endpointOf(assetURL, domain, ip, risk.TargetPort, risk.TargetScheme), basis); err != nil {
			return nil, err
		}
		return &TaskTargetHoneypotIsolation{Risk: risk}, nil
	}

	// suspected → avoided / isolated：插精确规则 + 翻状态，同一事务。
	kind, pattern, err := tthExactRule(assetURL, domain, ip, risk.TargetPort, risk.TargetScheme)
	if err != nil {
		return nil, err // 事务回滚：不留"看似已止损"的空记录
	}
	note := "§37.1 蜜罐止损: " + basis
	var blockRuleID int64
	if err := tx.QueryRow(`
		INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
		VALUES ($1, true, 'block', $2, $3, $4)
		RETURNING id`, taskID, kind, pattern, note).Scan(&blockRuleID); err != nil {
		return nil, err
	}
	newStatus := TTHStatusAvoided
	tsCol := "avoided_at"
	if toIsolated {
		newStatus, tsCol = TTHStatusIsolated, "isolated_at"
	}
	risk, err = scanTTH(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status=$3, block_rule_id=$4, `+tsCol+`=NOW(), resolved_at=NULL,
		    verification_basis=$5
		WHERE id=$1 AND task_id=$2
		RETURNING `+tthCols, riskID, taskID, newStatus, blockRuleID, basis))
	if err != nil {
		return nil, err
	}
	if err := stampTTHDisposalAudit(tx, &blockRuleID, taskID, risk, newStatus, pattern, basis); err != nil {
		return nil, err
	}
	return &TaskTargetHoneypotIsolation{
		Risk:             risk,
		AvoidanceApplied: newStatus == TTHStatusAvoided,
	}, nil
}

func endpointOf(assetURL, domain, ip string, port int, scheme string) string {
	if _, pattern, err := tthExactRule(assetURL, domain, ip, port, scheme); err == nil {
		return pattern
	}
	return fmt.Sprintf("%s://%s:%d", scheme, tthHostKey(assetURL, domain, ip), port)
}

// RecordAndContainTaskTargetHoneypot 把「一次有效信号 + 它的精确任务级止损」
// 做成**一个事务**。生成不了精确规则的信号整笔回滚——不会留下一条看似已经
// 止损、实际什么都没拦的审查记录（§37.1 关键纪律）。
func (d *DB) RecordAndContainTaskTargetHoneypot(in TaskTargetHoneypotInput, toIsolated bool, basis string) (*TaskTargetHoneypotIsolation, error) {
	in, err := normalizeTTHInput(in)
	if err != nil {
		return nil, err
	}
	if basis == "" {
		basis = in.Source + "/" + in.Signal + "/" + in.Confidence
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	risk, err := recordTTH(tx, in)
	if err != nil {
		return nil, err
	}
	result, err := containmentTx(tx, in.TaskID, risk.ID, toIsolated, basis)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// IsolateTaskTargetHoneypot 手动/升级隔离（operator 或佐证达标后的调用方）。
func (d *DB) IsolateTaskTargetHoneypot(taskID, riskID int64, basis string) (*TaskTargetHoneypotIsolation, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	result, err := containmentTx(tx, taskID, riskID, true, basis)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

// ResolveTaskTargetHoneypot 只停用本评估创建的规则。**刻意不复活被阻断的
// intent**——之前的高风险工作绝不因误报平反而被隐式重启（Pro 原注释纪律）。
// resolved 行收到新信号会复活回 suspected（recordTTH 的 UPSERT 分支）。
func (d *DB) ResolveTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypot, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var blockRuleID sql.NullInt64
	if err := tx.QueryRow(`SELECT block_rule_id FROM task_target_honeypots
		WHERE id=$1 AND task_id=$2 FOR UPDATE`, riskID, taskID).
		Scan(&blockRuleID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	if blockRuleID.Valid {
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=false
			WHERE id=$1 AND task_id=$2`, blockRuleID.Int64, taskID); err != nil {
			return nil, err
		}
	}
	risk, err := scanTTH(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='resolved', resolved_at=NOW(), verification_basis=''
		WHERE id=$1 AND task_id=$2
		RETURNING `+tthCols, riskID, taskID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return risk, nil
}

// ListTaskTargetHoneypots 返回任务的风险列表（含 resolved，供审计视图）。
func (d *DB) ListTaskTargetHoneypots(taskID int64) ([]*TaskTargetHoneypot, error) {
	rows, err := d.Query(`SELECT `+tthCols+` FROM task_target_honeypots
		WHERE task_id=$1 ORDER BY updated_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TaskTargetHoneypot
	for rows.Next() {
		r, err := scanTTH(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllTaskTargetHoneypots 返回全部任务的蜜罐风险（跨任务运营总览，§38）。
// status 为空 = 全部；limit 上限 500；按最近更新时间倒序。
func (d *DB) ListAllTaskTargetHoneypots(status string, limit int) ([]*TaskTargetHoneypot, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := d.Query(`SELECT `+tthCols+` FROM task_target_honeypots
		WHERE ($1 = '' OR status = $1)
		ORDER BY updated_at DESC, id DESC LIMIT $2`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*TaskTargetHoneypot
	for rows.Next() {
		r, err := scanTTH(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TaskTargetHoneypotByID 取单条（task 隔离）。
func (d *DB) TaskTargetHoneypotByID(taskID, riskID int64) (*TaskTargetHoneypot, error) {
	r, err := scanTTH(d.QueryRow(`SELECT `+tthCols+` FROM task_target_honeypots
		WHERE id=$1 AND task_id=$2`, riskID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
	}
	return r, err
}

// AssetSignalContext 为 enrich 管道的 detector 信号登记取资产上下文：
// 端点三元组（url/domain/ip）、端口与任务归属列表。
func (d *DB) AssetSignalContext(assetID int64) (assetURL, domain, ip string, port int, taskIDs []int64, err error) {
	var portAny sql.NullInt64
	err = d.QueryRow(`SELECT COALESCE(url,''), COALESCE(domain,''), COALESCE(ip,''), port
		FROM assets WHERE id=$1`, assetID).
		Scan(&assetURL, &domain, &ip, &portAny)
	if err != nil {
		return "", "", "", 0, nil, err
	}
	if portAny.Valid {
		port = int(portAny.Int64)
	}
	rows, err := d.Query(`SELECT unnest(task_ids) FROM assets WHERE id=$1`, assetID)
	if err != nil {
		return "", "", "", 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return "", "", "", 0, nil, err
		}
		taskIDs = append(taskIDs, id)
	}
	return assetURL, domain, ip, port, taskIDs, rows.Err()
}

// ============ §37.2 离线核验子意图（防误杀闭环） ============

// TTHAutoVerifyEligible 是 planner 态势里 auto_verify 标志的权威定义：
// 仅 suspected 且【从未派发过核验】的线索可派；低置信的 service_observation
// （纯观察、无行为矛盾）保持待观察——与 Pro planner 纪律一致。
func TTHAutoVerifyEligible(r *TaskTargetHoneypot) bool {
	if r == nil || r.Status != TTHStatusSuspected || r.VerificationIntentID != nil {
		return false
	}
	return !(r.Signal == "service_observation" && r.Confidence == "low")
}

// DispatchTaskTargetHoneypotVerification 把一条线索标记为"已派发核验"，
// 绑定核验子意图 id。三重防滥用（§37.2 纪律的数据库强制，不只靠 prompt）：
//  1. 核验意图必须属于本任务的探索图（tasks.exploration_id）；
//  2. 意图 payload 必须携带 target_honeypot_risk_id=本线索 id（主 Agent 交接锚点）；
//  3. 意图 anchors 只能含线索的 asset_id（不得夹带其他资产扩大视野）。
//
// 每条线索只派发一次：verification_intent_id 非空即拒绝（inconclusive/失败
// 不重派，由 planner 人工决策或等待新信号复活）。
func (d *DB) DispatchTaskTargetHoneypotVerification(taskID, riskID, verificationIntentID int64) (*TaskTargetHoneypot, error) {
	if taskID <= 0 || riskID <= 0 || verificationIntentID <= 0 {
		return nil, fmt.Errorf("%w: task/risk/intent ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	// 意图归属 + payload 锚点 + anchors 校验（一次查询拿齐）。
	var assetID int64
	var anchorCount, foreignAnchor int
	err = tx.QueryRow(`
		SELECT risk.asset_id,
		       count(a.asset_id),
		       count(a.asset_id) FILTER (WHERE a.asset_id IS NULL OR a.asset_id <> risk.asset_id)
		FROM task_target_honeypots risk
		JOIN tasks t   ON t.id = risk.task_id AND t.deleted_at IS NULL
		JOIN exploration_nodes n ON n.id = $3 AND n.exploration_id = t.exploration_id
		                         AND n.kind = 'intent'
		                         AND n.payload->>'target_honeypot_risk_id' = $4
		LEFT JOIN exploration_anchors a ON a.node_id = n.id
		WHERE risk.id=$1 AND risk.task_id=$2
		GROUP BY risk.asset_id`,
		riskID, taskID, verificationIntentID, strconv.FormatInt(riskID, 10)).
		Scan(&assetID, &anchorCount, &foreignAnchor)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: verification intent %d does not anchor this risk (payload target_honeypot_risk_id missing or foreign)", ErrTaskTargetHoneypotInvalid, verificationIntentID)
	}
	if err != nil {
		return nil, err
	}
	if anchorCount == 0 {
		return nil, fmt.Errorf("%w: verification intent must anchor the lead's asset %d", ErrTaskTargetHoneypotInvalid, assetID)
	}
	if foreignAnchor > 0 {
		return nil, fmt.Errorf("%w: verification intent anchors must contain only the lead's asset %d", ErrTaskTargetHoneypotInvalid, assetID)
	}
	// 一次性派发：status 仍 suspected 且从未派发。
	risk, err := scanTTH(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET verification_intent_id=$3, verification_at=NOW()
		WHERE id=$1 AND task_id=$2 AND status='suspected' AND verification_intent_id IS NULL
		RETURNING `+tthCols, riskID, taskID, verificationIntentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: risk %d is not suspected or already dispatched for verification (one-shot)", ErrTaskTargetHoneypotInvalid, riskID)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return risk, nil
}

// ReviewTaskTargetHoneypot 是 planner 的唯一状态裁定入口（§37.2）：
//   - confirmed      → 精确端点规避（containmentTx 全套：规则+状态+审计同事务）
//   - false_positive → 关闭线索（resolved；不复活任何被阻断的工作）
//   - inconclusive   → 保持 suspected（已派发标记保留，不重派）
//
// 前置：线索必须已派发且 verificationIntentID 与之严格对应（防止对未核验
// 线索直接裁定——"只有核验子意图的结果能更新状态"）。
func (d *DB) ReviewTaskTargetHoneypot(taskID, riskID, verificationIntentID int64, verdict string) (*TaskTargetHoneypot, error) {
	switch verdict {
	case "confirmed", "false_positive", "inconclusive":
	default:
		return nil, fmt.Errorf("%w: verdict must be confirmed/false_positive/inconclusive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	risk, err := scanTTH(tx.QueryRow(`SELECT `+tthCols+` FROM task_target_honeypots
		WHERE id=$1 AND task_id=$2 FOR UPDATE`, riskID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
	}
	if err != nil {
		return nil, err
	}
	if risk.VerificationIntentID == nil || *risk.VerificationIntentID != verificationIntentID {
		return nil, fmt.Errorf("%w: risk %d was not dispatched for verification by intent %d", ErrTaskTargetHoneypotInvalid, riskID, verificationIntentID)
	}
	if risk.Status != TTHStatusSuspected {
		return nil, fmt.Errorf("%w: risk %d is %s, review only applies to suspected", ErrTaskTargetHoneypotInvalid, riskID, risk.Status)
	}
	basis := "planner review (" + verdict + ") via intent " + strconv.FormatInt(verificationIntentID, 10)
	switch verdict {
	case "confirmed":
		// 规避精确端点——走 containmentTx 全套（规则插入 + 状态 + v8-H 审计
		// 原子；规则生成失败整笔回滚），再补裁决留痕。
		assetURL, domain, ip, err := d.assetEndpointTx(tx, risk.AssetID)
		if err != nil {
			return nil, err
		}
		kind, pattern, err := tthExactRule(assetURL, domain, ip, risk.TargetPort, risk.TargetScheme)
		if err != nil {
			return nil, err // 回滚：不留"看似已止损"的空记录
		}
		var blockRuleID int64
		if err := tx.QueryRow(`
			INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
			VALUES ($1, true, 'block', $2, $3, $4) RETURNING id`,
			taskID, kind, pattern, "§37.2 蜜罐核验确认: "+basis).Scan(&blockRuleID); err != nil {
			return nil, err
		}
		risk, err = scanTTH(tx.QueryRow(`
			UPDATE task_target_honeypots
			SET status=$3, block_rule_id=$4, avoided_at=NOW(), resolved_at=NULL,
			    verification_basis=$5, review_verdict='confirmed', reviewed_at=NOW()
			WHERE id=$1 AND task_id=$2
			RETURNING `+tthCols, riskID, taskID, TTHStatusAvoided, blockRuleID, basis))
		if err != nil {
			return nil, err
		}
		if err := stampTTHDisposalAudit(tx, &blockRuleID, taskID, risk, "avoid", pattern, basis); err != nil {
			return nil, err
		}
	case "false_positive":
		risk, err = scanTTH(tx.QueryRow(`
			UPDATE task_target_honeypots
			SET status='resolved', resolved_at=NOW(), review_verdict='false_positive',
			    reviewed_at=NOW(), verification_basis=$3
			WHERE id=$1 AND task_id=$2
			RETURNING `+tthCols, riskID, taskID, basis))
		if err != nil {
			return nil, err
		}
		if err := stampTTHDisposalAudit(tx, nil, taskID, risk, "close", "", basis); err != nil {
			return nil, err
		}
	case "inconclusive":
		risk, err = scanTTH(tx.QueryRow(`
			UPDATE task_target_honeypots
			SET review_verdict='inconclusive', reviewed_at=NOW(), verification_basis=$3
			WHERE id=$1 AND task_id=$2 AND status='suspected'
			RETURNING `+tthCols, riskID, taskID, basis))
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return risk, nil
}

// assetEndpointTx 在事务内取资产的端点三元组（url/domain/ip）。
func (d *DB) assetEndpointTx(q interface {
	QueryRow(string, ...any) *sql.Row
}, assetID int64) (assetURL, domain, ip string, err error) {
	err = q.QueryRow(`SELECT COALESCE(url,''), COALESCE(domain,''), COALESCE(ip,'')
		FROM assets WHERE id=$1`, assetID).Scan(&assetURL, &domain, &ip)
	return assetURL, domain, ip, err
}
