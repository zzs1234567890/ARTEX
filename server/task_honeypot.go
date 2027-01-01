package server

import (
	"net/http"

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
