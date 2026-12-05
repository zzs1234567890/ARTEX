package db

// v8-H (P2): append-only audit hash chain for intercept_pending.
//
// 设计要点（规划 §34.2）：
//   - row_hash = sha256(prev_hash + "|" + canonicalJSON(插入时不可变字段))
//   - 不可变字段 = id / rule_id / conversation_id / task_id / agent_name /
//     tool_name / tool_input / reason / created_at
//   - status / decision_source / audit / decided_at 会随人工决策变化，不纳入哈希，
//     否则每次正常审批都会让链失效（误报篡改）。
//   - 旧行与归档恢复行的 prev_hash/row_hash 为空串 → 校验时跳过（legacy），
//     新写入行自动从当前链尾起链。
//   - 并发插入用 advisory xact lock 串行取链尾，避免分叉。

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// interceptChainLockKey 独立于 schema migration lock（7337741001），
// 避免审计写入与启动 DDL 互锁。
const interceptChainLockKey int64 = 7337741002

// Decision source values. 旧值 rule/model/unknown 保留读兼容；
// 新值 judge/human/timeout/baseline/platform-tool 区分「规则拦」还是「人批/兜底」。
const (
	SourceRule         = "rule"
	SourceModel        = "model" // legacy: LLM judge 的旧标记
	SourceJudge        = "judge"
	SourceUnknown      = "unknown"
	SourceHuman        = "human"
	SourceTimeout      = "timeout"
	SourceBaseline     = "baseline"
	SourcePlatformTool = "platform-tool"
)

type interceptHashPayload struct {
	ID             int64           `json:"id"`
	RuleID         *int64          `json:"rule_id"`
	ConversationID *int64          `json:"conversation_id"`
	TaskID         *string         `json:"task_id"`
	AgentName      string          `json:"agent_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	Reason         string          `json:"reason"`
	CreatedAt      string          `json:"created_at"`
}

// computeInterceptRowHash 生成单行哈希。created_at 统一 UTC/RFC3339Nano，
// tool_input 用 PG RETURNING 返回的规范化 JSONB 字节，保证插入与校验口径一致。
func computeInterceptRowHash(prev string, p interceptHashPayload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(prev + "|" + string(b)))
	return hex.EncodeToString(sum[:]), nil
}

// stampInterceptHash 在 tx 内为刚插入的行回填链哈希；必须在 interceptChainLockKey
// 保护下、与 INSERT 同一事务内调用。raw 须为 PG RETURNING tool_input 的规范化字节。
func stampInterceptHash(tx *sql.Tx, id int64, ruleID, convID *int64, taskID *string,
	agentName, toolName string, raw json.RawMessage, reason string, createdAt time.Time) error {
	var prev string
	if err := tx.QueryRow(`SELECT COALESCE((SELECT row_hash FROM intercept_pending
		WHERE row_hash<>'' ORDER BY id DESC LIMIT 1),'')`).Scan(&prev); err != nil {
		return fmt.Errorf("chain prev: %w", err)
	}
	h, err := computeInterceptRowHash(prev, interceptHashPayload{
		ID:             id,
		RuleID:         ruleID,
		ConversationID: convID,
		TaskID:         taskID,
		AgentName:      agentName,
		ToolName:       toolName,
		ToolInput:      raw,
		Reason:         reason,
		CreatedAt:      createdAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return fmt.Errorf("chain hash: %w", err)
	}
	if _, err := tx.Exec(`UPDATE intercept_pending SET prev_hash=$2, row_hash=$3 WHERE id=$1`,
		id, prev, h); err != nil {
		return fmt.Errorf("chain stamp: %w", err)
	}
	return nil
}

// VerifyInterceptChain 全表校验哈希链。返回已校验行数、被篡改的 id 列表。
// row_hash='' 的行（legacy / 归档恢复）跳过，不参与链连续性判断。
func (d *DB) VerifyInterceptChain() (checked int, broken []int64, err error) {
	rows, err := d.Query(`SELECT id, rule_id, conversation_id, task_id, agent_name,
		tool_name, tool_input, reason, created_at, prev_hash, row_hash
		FROM intercept_pending ORDER BY id`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	last := ""
	for rows.Next() {
		var id int64
		var ruleID, convID *int64
		var taskID *string
		var agentName, toolName, reason, prev, rowHash string
		var raw []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &ruleID, &convID, &taskID, &agentName, &toolName,
			&raw, &reason, &createdAt, &prev, &rowHash); err != nil {
			return checked, broken, err
		}
		if rowHash == "" {
			continue // legacy / restored row: no hash recorded
		}
		checked++
		want, err := computeInterceptRowHash(prev, interceptHashPayload{
			ID:             id,
			RuleID:         ruleID,
			ConversationID: convID,
			TaskID:         taskID,
			AgentName:      agentName,
			ToolName:       toolName,
			ToolInput:      json.RawMessage(raw),
			Reason:         reason,
			CreatedAt:      createdAt.UTC().Format(time.RFC3339Nano),
		})
		if err != nil || want != rowHash || prev != last {
			broken = append(broken, id)
		}
		last = rowHash
	}
	return checked, broken, rows.Err()
}
