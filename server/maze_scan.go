package server

// §40（v12，反蜜罐二开规划 / 迷宫型蜜罐信号包 —— 通道 A 自动探测面）：
// 服务端周期扫描器。enrich 已在每次已验证 TLS 的 HTTP 探测后把紧凑指纹
// 写进 assets.extra.honeypot_surface；本扫描器按任务聚合这批指纹，跑纯函数
// mazedetect.Analyze，把达阈值（≥0.40）的端点登记为
//   task_target_honeypots(signal=maze_consistency, source=detector)
// 并把证据摘要写回 assets.extra.honeypot_maze。
//
// 纪律（与 §40.4.5 一致）：
//   - 只登记不处置：不写 assets.extra.honeypot_score（不触发资产闸门硬拦），
//     不自动隔离；后续一律走 planner 派发的一次性离线核验闭环。
//   - 幂等：digest（不含 surface.at）不变 → 不重复发信号/不写库。
//   - 不 ping-pong 复活：resolved 行只有在该资产留存的 maze digest 与本次
//     不同（簇构成变了）时才允许 recordTTH 复活。
//   - 默认关闭：settings.maze_detect_enabled 未设置/非真值时整段跳过；
//     honeypot_surface 仍照常采集，观察期后开闸可直接回算。

import (
	"encoding/json"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mazedetect"
)

const (
	settingMazeDetectEnabled = "maze_detect_enabled"
	mazeScanInterval         = 90 * time.Second
	mazeScanInitialDelay     = 30 * time.Second
	mazeScanTaskLimit        = 200
)

// mazeDetectEnabled 读取扫描器总开关。默认关（保守决策 §40.12-1）。
func mazeDetectEnabled(pg *db.DB) bool {
	if pg == nil {
		return false
	}
	v, ok, err := pg.GetSetting(settingMazeDetectEnabled)
	if err != nil || !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "on", "yes":
		return true
	}
	return false
}

// runMazeScanner 是扫描器主循环：启动后 30s 先跑一轮，之后每 90s 一轮。
func (s *Server) runMazeScanner() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	first := time.NewTimer(mazeScanInitialDelay)
	defer first.Stop()
	ticker := time.NewTicker(mazeScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-first.C:
		case <-ticker.C:
		}
		if !mazeDetectEnabled(s.m.pg) {
			continue
		}
		s.mazeScanOnce(time.Now())
	}
}

// mazeScanOnce 扫描一轮所有近 7 天活跃任务。
func (s *Server) mazeScanOnce(now time.Time) {
	tasks, err := s.m.pg.ListMazeScanTasks(mazeScanTaskLimit)
	if err != nil {
		log.Printf("[maze] 取扫描任务失败: %v", err)
		return
	}
	for _, taskID := range tasks {
		rows, err := s.m.pg.ListMazeEndpoints(taskID)
		if err != nil {
			log.Printf("[maze] 取任务端点失败 task=%d: %v", taskID, err)
			continue
		}
		s.mazeScanTask(taskID, rows, now)
	}
}

// mazeEmitAllowed 是 §40.4.5 的发射/幂等判定（纯函数，便于单测）：
//   - 无既有行 → 发；
//   - avoided/isolated → 永不改写（已处置行不受周期扫描影响）；
//   - resolved → 仅当留存的 maze digest 非空且与本次不同（簇构成变了）才复活；
//   - suspected → digest 变化才重发。
func mazeEmitAllowed(prev *db.TaskTargetHoneypot, prevDigest string, f mazedetect.Finding) bool {
	if prev == nil {
		return true
	}
	switch prev.Status {
	case db.TTHStatusAvoided, db.TTHStatusIsolated:
		return false
	case db.TTHStatusResolved:
		return prevDigest != "" && prevDigest != f.Digest
	default:
		return prevDigest != f.Digest
	}
}

func mazeEndpointKey(assetID int64, port int, scheme string) string {
	return strconv.FormatInt(assetID, 10) + "|" + strconv.Itoa(port) + "|" + strings.ToLower(scheme)
}

// mazeScanTask 对一个任务做一次分析并登记。返回本轮实际写入/复活数。
func (s *Server) mazeScanTask(taskID int64, rows []db.MazeEndpoint, now time.Time) int {
	if len(rows) < mazedetect.MinEndpoints {
		return 0
	}
	endpoints := make([]mazedetect.Endpoint, 0, len(rows))
	digestByAsset := make(map[int64]string, len(rows))
	hostByAsset := make(map[int64]string, len(rows))
	for _, r := range rows {
		var surf mazedetect.Surface
		if err := json.Unmarshal(r.Surface, &surf); err != nil || surf.V != mazedetect.Version {
			continue
		}
		endpoints = append(endpoints, mazedetect.Endpoint{
			AssetID: r.AssetID,
			URL:     r.URL,
			Host:    r.Host,
			Port:    r.Port,
			Scheme:  r.Scheme,
			Title:   r.Title,
			Surface: &surf,
		})
		hostByAsset[r.AssetID] = r.Host
		if len(r.Maze) > 0 {
			var mx struct {
				Digest string `json:"digest"`
			}
			if json.Unmarshal(r.Maze, &mx) == nil {
				digestByAsset[r.AssetID] = mx.Digest
			}
		}
	}
	if len(endpoints) < mazedetect.MinEndpoints {
		return 0
	}
	findings := mazedetect.Analyze(endpoints, now)
	if len(findings) == 0 {
		return 0
	}
	risks, err := s.m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		log.Printf("[maze] 取既有线索失败 task=%d: %v", taskID, err)
		return 0
	}
	riskByKey := make(map[string]*db.TaskTargetHoneypot, len(risks))
	for _, r := range risks {
		riskByKey[mazeEndpointKey(r.AssetID, r.TargetPort, r.TargetScheme)] = r
	}
	written := 0
	for _, f := range findings {
		prev := riskByKey[mazeEndpointKey(f.AssetID, f.Port, f.Scheme)]
		prevDigest := digestByAsset[f.AssetID]
		if !mazeEmitAllowed(prev, prevDigest, f) {
			continue
		}
		dec, err := s.m.pg.RecordTaskTargetHoneypotSignal(db.TaskTargetHoneypotInput{
			TaskID:     taskID,
			AssetID:    f.AssetID,
			Port:       f.Port,
			Scheme:     f.Scheme,
			Source:     "detector",
			Signal:     "maze_consistency",
			Confidence: f.Confidence,
		})
		if err != nil {
			log.Printf("[maze] 信号登记失败 task=%d asset=%d: %v", taskID, f.AssetID, err)
			continue
		}
		if err := s.mazeMergeExtra(f.AssetID, map[string]any{
			"honeypot_maze": map[string]any{
				"score":      f.Score,
				"confidence": f.Confidence,
				"families":   f.Families,
				"peers":      f.Peers,
				"digest":     f.Digest,
				"at":         now.Unix(),
			},
		}); err != nil {
			log.Printf("[maze] 证据写回失败 task=%d asset=%d: %v", taskID, f.AssetID, err)
		}
		digestByAsset[f.AssetID] = f.Digest
		written++
		status := ""
		if dec.Risk != nil {
			status = dec.Risk.Status
		}
		log.Printf("[maze] task=%d asset=%d endpoint=%s://%s:%d score=%.2f conf=%s families=%v peers=%d digest=%s status=%s",
			taskID, f.AssetID, f.Scheme, hostByAsset[f.AssetID], f.Port, f.Score, f.Confidence, f.Families, f.Peers, f.Digest, status)
	}
	return written
}

// mazeMergeExtra 把证据摘要写进资产 extra（优先复用 Manager 的 AssetStore）。
func (s *Server) mazeMergeExtra(assetID int64, patch map[string]any) error {
	if s.m.assets != nil {
		return s.m.assets.MergeExtra(assetID, patch)
	}
	if s.m.pg != nil {
		return s.m.pg.Assets().MergeExtra(assetID, patch)
	}
	return nil
}
