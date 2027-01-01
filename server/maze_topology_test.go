package server

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mazegraph"
)

func TestMazeEmitAllowedDigest(t *testing.T) {
	prev := func(status string) *db.TaskTargetHoneypot {
		return &db.TaskTargetHoneypot{Status: status}
	}
	cases := []struct {
		name   string
		prev   *db.TaskTargetHoneypot
		before string
		next   string
		want   bool
	}{
		{"no row", nil, "", "t1:aaa", true},
		{"avoided", prev(db.TTHStatusAvoided), "t1:aaa", "t1:bbb", false},
		{"isolated", prev(db.TTHStatusIsolated), "", "t1:bbb", false},
		{"resolved empty digest", prev(db.TTHStatusResolved), "", "t1:bbb", false},
		{"resolved same digest", prev(db.TTHStatusResolved), "t1:bbb", "t1:bbb", false},
		{"resolved changed digest", prev(db.TTHStatusResolved), "t1:aaa", "t1:bbb", true},
		{"suspected same digest", prev(db.TTHStatusSuspected), "t1:bbb", "t1:bbb", false},
		{"suspected changed digest", prev(db.TTHStatusSuspected), "t1:aaa", "t1:bbb", true},
	}
	for _, c := range cases {
		if got := mazeEmitAllowedDigest(c.prev, c.before, c.next); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// TestMazeTopologyScannerRoundPG 验证 §41 P1 扫描器全链路（真实 PG，不起 HTTP）：
// 合成 10 跳线索链 → 登记 maze_topology(detector, medium) + 写 topology 摘要 →
// 幂等 → resolved 同 digest 不复活 → 链延长 digest 变化复活。
func TestMazeTopologyScannerRoundPG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("no PG: %v", err)
	}
	task, err := pg.CreateTask("maze topology 测试", "§41 P1 拓扑扫描器端到端", nil, 0, 0)
	if err != nil {
		t.Skipf("create task: %v", err)
	}
	origDetect, hadDetect, _ := pg.GetSetting(settingMazeDetectEnabled)
	origTopo, hadTopo, _ := pg.GetSetting(settingMazeTopologyEnabled)
	restoreSetting := func(key, val string, had bool) {
		if had {
			_ = pg.SetSetting(key, val)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
		}
	}
	t.Cleanup(func() {
		restoreSetting(settingMazeDetectEnabled, origDetect, hadDetect)
		restoreSetting(settingMazeTopologyEnabled, origTopo, hadTopo)
	})
	_ = pg.SetBool(settingMazeDetectEnabled, false)
	_ = pg.SetBool(settingMazeTopologyEnabled, false)
	var assetIDs []int64
	var intentIDs []int64
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = pg.Exec(`DELETE FROM task_target_honeypots WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM exploration_edges WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = pg.Exec(`DELETE FROM exploration_anchors WHERE node_id = ANY($1)`, intentIDs)
		_, _ = pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
		for _, id := range assetIDs {
			_, _ = pg.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
	})

	addLink := func(i int) (int64, int64) {
		var nid, aid int64
		host := fmt.Sprintf("topo-chain-%d.invalid", i)
		if err := pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, state, payload)
			VALUES ($1,'intent','done',jsonb_build_object('summary','follow lead')) RETURNING id`,
			task.ExplorationID).Scan(&nid); err != nil {
			t.Fatal(err)
		}
		if err := pg.QueryRow(`INSERT INTO assets(type, url, domain, task_ids, page_title, last_seen)
			VALUES ('service', $1, $2, ARRAY[$3]::bigint[], $4, $5) RETURNING id`,
			"http://"+host+":8080/", host, task.ID, "Site "+strconv.Itoa(i), time.Now()).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`, nid, aid); err != nil {
			t.Fatal(err)
		}
		if len(intentIDs) > 0 {
			if _, err := pg.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
				VALUES ($1,$2,'spawns',$3)`, task.ExplorationID, intentIDs[len(intentIDs)-1], nid); err != nil {
				t.Fatal(err)
			}
		}
		intentIDs = append(intentIDs, nid)
		assetIDs = append(assetIDs, aid)
		return nid, aid
	}
	for i := 1; i <= mazegraph.MinChainLength+2; i++ {
		addLink(i)
	}
	// 两条「差一轮」结构证据。
	if _, err := pg.Exec(`INSERT INTO activity(exploration_id, node_id, kind, summary, metadata)
		VALUES ($1,$2,'tool_result','partial response needs next-step','{"truncated":true}'::jsonb),
		       ($1,$3,'tool_result','fragment shard 1/2','{}'::jsonb)`,
		task.ExplorationID, intentIDs[1], intentIDs[3]); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg}}
	// 总闸/拓扑开关默认关：整轮扫描不写入。
	s.mazeScanOnce(time.Now())
	if risks, err := pg.ListTaskTargetHoneypots(task.ID); err != nil || len(risks) != 0 {
		t.Fatalf("default-off scanner must not emit: risks=%v err=%v", risks, err)
	}
	// 只开拓扑开关、不开总闸：仍不写入（§41.4）。
	if err := pg.SetSetting(settingMazeTopologyEnabled, "true"); err != nil {
		t.Fatal(err)
	}
	s.mazeScanOnce(time.Now())
	if risks, err := pg.ListTaskTargetHoneypots(task.ID); err != nil || len(risks) != 0 {
		t.Fatalf("topology switch without master switch must not emit: risks=%v err=%v", risks, err)
	}
	if err := pg.SetSetting(settingMazeDetectEnabled, "true"); err != nil {
		t.Fatal(err)
	}
	if n := s.mazeTopologyScanTask(task.ID); n != 1 {
		t.Fatalf("first topology scan wrote %d, want 1", n)
	}
	risks, err := pg.ListTaskTargetHoneypots(task.ID)
	if err != nil || len(risks) != 1 {
		t.Fatalf("want 1 topology risk, got %v err=%v", risks, err)
	}
	r := risks[0]
	if r.Source != "detector" || r.Signal != "maze_topology" || r.Confidence != "medium" ||
		r.Status != db.TTHStatusSuspected || !db.TTHAutoVerifyEligible(r) {
		t.Fatalf("unexpected topology risk: %+v", r)
	}
	ev := pg.AssetMazeEvidence(r.AssetID)
	if ev == nil {
		t.Fatal("topology evidence missing")
	}
	topo, ok := ev["topology"].(map[string]any)
	if !ok || topo["L"] != float64(mazegraph.MinChainLength+2) || topo["digest"] == "" {
		t.Fatalf("unexpected topology evidence: %+v", ev)
	}
	digest := topo["digest"].(string)

	// 二次扫描：digest 不变 → 幂等。
	if n := s.mazeTopologyScanTask(task.ID); n != 0 {
		t.Fatalf("second topology scan wrote %d, want 0", n)
	}
	// resolved 同 digest 不复活。
	if _, err := pg.ResolveTaskTargetHoneypot(task.ID, r.ID); err != nil {
		t.Fatal(err)
	}
	if n := s.mazeTopologyScanTask(task.ID); n != 0 {
		t.Fatalf("same digest must not revive resolved topology lead, wrote %d", n)
	}
	// 链延长一跳 → digest 变化 → 复活为全新 suspected。
	addLink(mazegraph.MinChainLength + 3)
	if n := s.mazeTopologyScanTask(task.ID); n != 1 {
		t.Fatalf("chain growth must revive topology lead, wrote %d", n)
	}
	revived, err := pg.TaskTargetHoneypotByID(task.ID, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if revived.Status != db.TTHStatusSuspected || revived.Signal != "maze_topology" || revived.VerificationIntentID != nil {
		t.Fatalf("revived row not clean: %+v", revived)
	}
	if !db.TTHAutoVerifyEligible(revived) {
		t.Fatal("revived topology lead must be auto_verify eligible")
	}
	ev2 := pg.AssetMazeEvidence(revived.AssetID)
	if ev2 == nil || ev2["topology"].(map[string]any)["digest"] == digest {
		t.Fatalf("topology digest must change after chain growth: %+v", ev2)
	}
}
