package server

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mazedetect"
	"github.com/Autumn-27/artex/traffic"
)

// TestMazeTrafficEvidenceBridgePG verifies settings.maze_traffic_evidence
// default-off and strict host ownership against a real recording-proxy SQLite.
func TestMazeTrafficEvidenceBridgePG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("no PG: %v", err)
	}
	orig, had, _ := pg.GetSetting(settingMazeTrafficEvidence)
	t.Cleanup(func() {
		if had {
			_ = pg.SetSetting(settingMazeTrafficEvidence, orig)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMazeTrafficEvidence)
		}
	})
	_ = pg.SetBool(settingMazeTrafficEvidence, false)

	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	s := &Server{m: &Manager{pg: pg, traffic: tr}}

	add := func(id, host, path string, status int, body string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
			VALUES(?,1,?,'GET',?,?,?,'text/html',0,?,'')`, id, host, path, "http://"+host+path, status, len(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body)
			VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?,?)`, id, []byte{}, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	add("404-a", "allowed.test", "/gone-legacy", 404, "standard not found")
	add("soft-1", "allowed.test", "/random-aabbccdd1122", 200, "hidden secret one")
	add("soft-2", "allowed.test", "/random-9988776655aa", 200, "hidden secret two")
	add("soft-3", "allowed.test", "/no-such-thing-xyz", 200, "hidden secret three")
	for i := 0; i < 10; i++ {
		st := 404
		if i < 6 {
			st = 200
		}
		add(fmt.Sprintf("word-%d", i), "allowed.test", "/admin", st, "word page")
	}
	for i := 0; i < 20; i++ {
		add(fmt.Sprintf("out-%d", i), "outsider.test", "/admin", 200, "outsider")
	}

	eps := []mazedetect.Endpoint{{
		AssetID: 1, Host: "allowed.test", Port: 443, Scheme: "https", Title: "Alpha Site",
		Surface: &mazedetect.Surface{V: mazedetect.Version, ST: 200},
	}}
	s.mazeApplyTrafficEvidence(eps)
	if eps[0].Surface.N404 != "" || eps[0].Surface.Hit != "" {
		t.Fatalf("default-off switch must not enrich: %+v", eps[0].Surface)
	}

	_ = pg.SetBool(settingMazeTrafficEvidence, true)
	s.mazeApplyTrafficEvidence(eps)
	if eps[0].Surface.N404 != "3/3" || eps[0].Surface.Hit != "6/10" {
		t.Fatalf("unexpected passive buckets: n404=%q hit=%q", eps[0].Surface.N404, eps[0].Surface.Hit)
	}
	if strings.Contains(eps[0].Surface.Hit, "26") {
		t.Fatal("outsider host affected task hit bucket")
	}
}
