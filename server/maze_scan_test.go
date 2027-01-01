package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mazedetect"
)

// TestMazeEmitAllowed 锁定 §40.4.5 发射/幂等/不复活判定（纯函数，无 DB）。
func TestMazeEmitAllowed(t *testing.T) {
	f := mazedetect.Finding{Digest: "bbbbbbbb"}
	prev := func(status string) *db.TaskTargetHoneypot {
		return &db.TaskTargetHoneypot{Status: status}
	}
	cases := []struct {
		name       string
		prev       *db.TaskTargetHoneypot
		prevDigest string
		want       bool
	}{
		{"no existing row", nil, "", true},
		{"avoided never rewritten", prev(db.TTHStatusAvoided), "aaaaaaaa", false},
		{"isolated never rewritten", prev(db.TTHStatusIsolated), "", false},
		{"resolved without stored digest never revived", prev(db.TTHStatusResolved), "", false},
		{"resolved same digest stays resolved", prev(db.TTHStatusResolved), "bbbbbbbb", false},
		{"resolved changed digest revives", prev(db.TTHStatusResolved), "aaaaaaaa", true},
		{"suspected same digest skipped", prev(db.TTHStatusSuspected), "bbbbbbbb", false},
		{"suspected changed digest emitted", prev(db.TTHStatusSuspected), "aaaaaaaa", true},
		{"suspected no digest emitted", prev(db.TTHStatusSuspected), "", true},
	}
	for _, c := range cases {
		if got := mazeEmitAllowed(c.prev, c.prevDigest, f); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestMazeEndpointKey(t *testing.T) {
	if got := mazeEndpointKey(7, 443, "HTTPS"); got != "7|443|https" {
		t.Fatalf("key=%q", got)
	}
}

func mazeTestSurfaceJSON(t *testing.T, now time.Time) string {
	t.Helper()
	const s1 = "The requested workspace resource could not be located in this deployment please verify the identifier and retry"
	const s2 = "Generated records are synchronized across every regional gateway node by the scheduler without manual approval"
	body := `{"error":{"message":"` + s1 + `","detail":"` + s2 + `","trace":"twk_AbCdEfGhIjKlMnOpQrStUvWx","code":"missing"}}`
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Server", "nginx/1.18.0")
	h.Set("X-Request-Id", "r-1")
	s := mazedetect.Extract(404, h, []byte(body), now)
	if s == nil {
		t.Fatal("nil test surface")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestMazeScannerRoundPG 端到端（真实 PG，仅 db+扫描器逻辑，不起 HTTP 服务）：
// 3 个合成迷宫端点 → 扫描登记 maze_consistency(high) + 写 honeypot_maze →
// 二次扫描幂等 → resolved 同 digest 不复活 → 簇增大（digest 变化）复活为
// 全新 suspected（核验留痕清空 + auto_verify 恢复）。
func TestMazeScannerRoundPG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("no PG: %v", err)
	}
	task, err := pg.CreateTask("maze scanner 测试", "§40 扫描器端到端", nil, 0, 0)
	if err != nil {
		t.Skipf("create task: %v", err)
	}
	now := time.Now()
	surface := mazeTestSurfaceJSON(t, now)
	var assetIDs []int64
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM task_target_honeypots WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		for _, id := range assetIDs {
			_, _ = pg.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
	})

	titles := map[int]string{1: "Alpha Console", 2: "Beta Console", 3: "Gamma Console", 4: "Delta Console"}
	insert := func(i int) int64 {
		host := fmt.Sprintf("maze-test-%d.invalid", i)
		var id int64
		if err := pg.QueryRow(`
			INSERT INTO assets(type, url, domain, ip, service_type, page_title, task_ids, extra, last_seen)
			VALUES ('service', $1, $2, $3, 'http', $4, ARRAY[$5]::bigint[], jsonb_build_object('honeypot_surface', $6::jsonb), $7)
			RETURNING id`,
			"http://"+host+":8080/", host, "10.77.0."+strconv.Itoa(i),
			titles[i], task.ID, surface, now).Scan(&id); err != nil {
			t.Fatalf("insert asset: %v", err)
		}
		assetIDs = append(assetIDs, id)
		return id
	}
	for i := 1; i <= 3; i++ {
		insert(i)
	}

	s := &Server{m: &Manager{pg: pg}}
	loadRows := func() []db.MazeEndpoint {
		rows, err := pg.ListMazeEndpoints(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	rows := loadRows()
	if len(rows) != 3 {
		t.Fatalf("want 3 maze endpoints, got %d", len(rows))
	}
	if n := s.mazeScanTask(task.ID, rows, now); n != 3 {
		t.Fatalf("first scan wrote %d, want 3", n)
	}
	risks, err := pg.ListTaskTargetHoneypots(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(risks) != 3 {
		t.Fatalf("want 3 risks, got %d", len(risks))
	}
	var resolvedID int64
	for _, r := range risks {
		if r.Source != "detector" || r.Signal != "maze_consistency" || r.Status != db.TTHStatusSuspected {
			t.Fatalf("unexpected risk: %+v", r)
		}
		if r.Confidence != "high" {
			t.Fatalf("want high confidence from 3 families, got %s", r.Confidence)
		}
		if !db.TTHAutoVerifyEligible(r) {
			t.Fatalf("maze lead must be auto_verify eligible: %+v", r)
		}
		resolvedID = r.ID
	}
	// Evidence written onto assets.extra.honeypot_maze.
	var evCount int
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE id = ANY($1) AND extra ? 'honeypot_maze'`, assetIDs).Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	if evCount != 3 {
		t.Fatalf("honeypot_maze evidence written to %d assets, want 3", evCount)
	}
	// §41 P3-B：达阈值登记的资产证据必须带 tainted=true（凭证按污染处理）。
	var oneAsset int64
	if err := pg.QueryRow(`SELECT id FROM assets WHERE id = ANY($1) AND extra ? 'honeypot_maze' LIMIT 1`, assetIDs).Scan(&oneAsset); err != nil {
		t.Fatal(err)
	}
	var mazeRaw []byte
	if err := pg.QueryRow(`SELECT extra->'honeypot_maze' FROM assets WHERE id=$1`, oneAsset).Scan(&mazeRaw); err != nil {
		t.Fatal(err)
	}
	var maze map[string]any
	if err := json.Unmarshal(mazeRaw, &maze); err != nil {
		t.Fatal(err)
	}
	if maze["tainted"] != true {
		t.Fatalf("honeypot_maze evidence must mark tainted=true (P3-B), got: %v", maze)
	}

	// 二次扫描：digest 不变 → 幂等跳过。
	if n := s.mazeScanTask(task.ID, loadRows(), now.Add(time.Minute)); n != 0 {
		t.Fatalf("second scan wrote %d, want 0 (idempotent)", n)
	}

	// 解除一条线索；同 digest 周期扫描不得复活。
	if _, err := pg.ResolveTaskTargetHoneypot(task.ID, resolvedID); err != nil {
		t.Fatal(err)
	}
	if n := s.mazeScanTask(task.ID, loadRows(), now.Add(2*time.Minute)); n != 0 {
		t.Fatalf("same digest must not revive resolved lead, wrote %d", n)
	}

	// 簇增大到 4 个端点 → digest 变化 → 已解除线索复活为全新 suspected。
	insert(4)
	rows = loadRows()
	if len(rows) != 4 {
		t.Fatalf("want 4 endpoints, got %d", len(rows))
	}
	if n := s.mazeScanTask(task.ID, rows, now.Add(3*time.Minute)); n != 4 {
		t.Fatalf("cluster growth must re-emit 4 findings, wrote %d", n)
	}
	revived, err := pg.TaskTargetHoneypotByID(task.ID, resolvedID)
	if err != nil {
		t.Fatal(err)
	}
	if revived.Status != db.TTHStatusSuspected || revived.Signal != "maze_consistency" || revived.VerificationIntentID != nil {
		t.Fatalf("resolved lead must revive cleanly: %+v", revived)
	}
	if !db.TTHAutoVerifyEligible(revived) {
		t.Fatal("revived lead must be auto_verify eligible")
	}
}
