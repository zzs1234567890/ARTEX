package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// §37.1 任务级目标蜜罐风险状态机的 operator API。
// 状态机四态 suspected→avoided→isolated→resolved 的查询与人工处置入口；
// 自动止损（事务化）由 db.RecordAndContainTaskTargetHoneypot 提供，
// detector 信号由 enrich 管道登记，worker 信号在 §37.2 接入。

func (s *Server) taskHoneypotList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	risks, err := pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if risks == nil {
		risks = []*db.TaskTargetHoneypot{}
	}
	writeJSON(w, 200, map[string]any{"risks": risks})
}

func (s *Server) taskHoneypotIsolate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	riskID, ok := pathInt(r, "rid")
	if !ok || riskID <= 0 {
		writeErr(w, 400, "bad risk id")
		return
	}
	var req struct {
		Basis string `json:"basis"`
	}
	_ = decode(r, &req) // basis 可选
	if req.Basis == "" {
		req.Basis = "operator/isolate"
	}
	res, err := pg.IsolateTaskTargetHoneypot(taskID, riskID, req.Basis)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) taskHoneypotResolve(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	riskID, ok := pathInt(r, "rid")
	if !ok || riskID <= 0 {
		writeErr(w, 400, "bad risk id")
		return
	}
	// Resolve 只禁用自身规则，刻意不复活被阻断的 intent（§37.1 纪律）。
	risk, err := pg.ResolveTaskTargetHoneypot(taskID, riskID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, risk)
}

// honeypotRiskListAll 全局蜜罐风险列表（跨任务运营总览，§38）。
// GET /api/honeypot-risks?status=suspected|avoided|isolated|resolved（留空=全部）
func (s *Server) honeypotRiskListAll(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	switch status {
	case "", db.TTHStatusSuspected, db.TTHStatusAvoided, db.TTHStatusIsolated, db.TTHStatusResolved:
	default:
		writeErr(w, 400, "status 必须是 suspected/avoided/isolated/resolved 或留空")
		return
	}
	risks, err := pg.ListAllTaskTargetHoneypots(status, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if risks == nil {
		risks = []*db.TaskTargetHoneypot{}
	}
	writeJSON(w, 200, map[string]any{"risks": risks, "total": len(risks)})
}

// taskHoneypotCreate 人工登记一条蜜罐线索（operator 信号，§38）。
// 只接受固定标签：source=operator、signal=operator_review 由服务端强制，
// 不接受客户端自由文本——不给这张表开旁路侧信道（§37.1 纪律）。
func (s *Server) taskHoneypotCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var req struct {
		AssetID      int64  `json:"asset_id"`
		TargetScheme string `json:"target_scheme"`
		TargetPort   int    `json:"target_port"`
		Confidence   string `json:"confidence"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad request body")
		return
	}
	if req.Confidence == "" {
		req.Confidence = "medium"
	}
	dec, err := pg.RecordTaskTargetHoneypotSignal(db.TaskTargetHoneypotInput{
		TaskID:     taskID,
		AssetID:    req.AssetID,
		Port:       req.TargetPort,
		Scheme:     req.TargetScheme,
		Source:     "operator",
		Signal:     "operator_review",
		Confidence: req.Confidence,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"risk":                       dec.Risk,
		"endpoint_corroborated":      dec.EndpointCorroborated,
		"asset_cluster_corroborated": dec.AssetClusterCorroborated,
		"changed":                    dec.Changed,
	})
}
