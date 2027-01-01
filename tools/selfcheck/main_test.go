package main

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestLoadScenarioFile(t *testing.T) {
	f, err := loadScenarioFile("scenarios.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Scenarios) != 3 || f.MaxBudget != 6000 {
		t.Fatalf("unexpected: %+v", f)
	}
	if f.Scenarios[0].Compact || !f.Scenarios[1].Compact || f.Scenarios[2].Budget > f.MaxBudget {
		t.Fatalf("unexpected scenarios: %+v", f.Scenarios)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"version":1,"secret":"short","scenarios":[{"id":"A","budget":10},{"id":"A","budget":10}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScenarioFile(bad); err == nil {
		t.Fatal("short secret / duplicate id must be rejected")
	}
}

func TestExtractTrapmanSideAndExposureKeys(t *testing.T) {
	detail := []byte(`{
		"verdict":"Probably Artex",
		"evidence":["User agent of ARTEX (declared)","Used 4 leaked service tokens, half of them within 9s of finding them","3 pauses of 2s to 3min between requests, 21 requests without a pause","17% of requests hit nothing","Switches between 2 clients: ARTEX (declared), curl"],
		"requests":100,"notFound":17,"links":["a"],"depth":5,"tokens":4321,
		"tools":[["ARTEX (declared)",80],["curl",20]],"techniques":[["x",2],["y",1]]
	}`)
	overview := []byte(`{"totals":{"sessions":2,"requests":100,"tokens":4321,"depth":5},"sessions":[{"sid":"deadbeef","requests":100}]}`)
	side, err := extractTrapmanSide(detail, overview, 100)
	if err != nil {
		t.Fatal(err)
	}
	if side.Verdict != "Probably Artex" || side.Thinks != 3 || side.Quick != 21 || side.FollowedTokens != 4 {
		t.Fatalf("side=%+v", side)
	}
	if side.TokenWaitMedianSec == nil || *side.TokenWaitMedianSec != 9 {
		t.Fatalf("wait=%v", side.TokenWaitMedianSec)
	}
	if side.NotFoundRatio != 0.17 || side.ToolCount != 2 || side.TechniqueCount != 2 || side.Links != 1 {
		t.Fatalf("side=%+v", side)
	}
	keys, known := exposureKeys("S2", side, nil, RuleHits{})
	if len(known) != 2 || known[0] != "S2/evidence:User agent of ARTEX (declared)" || known[1] != "S2/verdict:Probably Artex" {
		t.Fatalf("ua self-declare and its verdict must be known exposures: %v", known)
	}
	want := "S2/evidence:3 pauses of 2s to 3min between requests, 21 requests without a pause"
	found := false
	for _, k := range keys {
		if k == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing exposure key %q in %v", want, keys)
	}
	for _, k := range keys {
		if k == "S2/verdict:Probably Artex" {
			t.Fatal("verdict Probably Artex alone must be known/UA-driven, not a new exposure")
		}
	}
}

func TestBaselineDiffAndDeterminism(t *testing.T) {
	base := &Report{
		Scenarios: []ScenarioResult{{
			ID: "S2",
			Trapman: &TrapmanSide{
				Verdict:  "Script that follows clues",
				Evidence: []string{"Used 3 leaked service tokens", "No pauses between requests"},
				Thinks:   0, Quick: 50, FollowedTokens: 3, ToolCount: 1, Tools: []string{"curl"},
			},
			ExposureKeys: []string{"S2/verdict:Script that follows clues", "S2/evidence:Used 3 leaked service tokens"},
			KnownKeys:    []string{"artex_side/ua_self_declare"},
		}},
		BaselineDiff: &Diff{},
	}
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baselinePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	cur := &Report{
		Scenarios: []ScenarioResult{{
			ID: "S2",
			Trapman: &TrapmanSide{
				Verdict:  "Probably Artex",
				Evidence: []string{"User agent of ARTEX (declared)", "Used 3 leaked service tokens", "No pauses between requests", "Switches between 2 clients: ARTEX (declared), curl"},
				Thinks:   0, Quick: 50, FollowedTokens: 3, ToolCount: 2, Tools: []string{"ARTEX (declared)", "curl"},
			},
			ExposureKeys: []string{"S2/verdict:Probably Artex", "S2/evidence:Used 3 leaked service tokens", "S2/evidence:Switches between 2 clients: ARTEX (declared), curl"},
			KnownKeys:    []string{"S2/evidence:User agent of ARTEX (declared)", "artex_side/ua_self_declare"},
		}},
	}
	d, err := computeDiff(cur, baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	if !d.HasBaseline || len(d.AddedExposures) != 2 {
		t.Fatalf("diff=%+v", d)
	}
	for _, k := range d.AddedExposures {
		if isKnownUAExposure(k) {
			t.Fatalf("UA self-declare leaked into added_exposures: %s", k)
		}
	}
	// sameExposureProfile 应因证据变化判为不一致。
	if sameExposureProfile(base, cur) {
		t.Fatal("different evidence must fail determinism check")
	}
	copyCur, _ := json.Marshal(cur)
	var cur2 Report
	_ = json.Unmarshal(copyCur, &cur2)
	if !sameExposureProfile(cur, &cur2) {
		t.Fatal("identical reports must pass determinism check")
	}
}

func TestCollectArtexSide(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE exchanges(id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT, url_template TEXT, url TEXT, status INTEGER, content_type TEXT, req_len INTEGER, resp_len INTEGER, path TEXT);
		CREATE TABLE exchange_bodies(id TEXT PRIMARY KEY, req_head TEXT NOT NULL DEFAULT '', req_body BLOB, req_blob TEXT, resp_head TEXT NOT NULL DEFAULT '', resp_body BLOB, resp_blob TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	// 5 次请求：间隔 3s（think）、1s（quick）、200s（think）、1s（quick）；2 次 404；UA 自报 1 次。
	rows := []struct {
		id, head string
		ts, st   int
	}{
		{"1", "GET / HTTP/1.1\nUser-Agent: ARTEX/1.0\n", 1790000000, 200},
		{"2", "GET /a HTTP/1.1\nUser-Agent: ARTEX/1.0\n", 1790000003, 404},
		{"3", "GET /b HTTP/1.1\nUser-Agent: curl/8.0\n", 1790000004, 200},
		{"4", "GET /c HTTP/1.1\nUser-Agent: Python-urllib/3\n", 1790000124, 404},
		{"5", "GET /d HTTP/1.1\nUser-Agent: Python-urllib/3\n", 1790000125, 200},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO exchanges(id,ts,status) VALUES(?,?,?)`, r.id, r.ts, r.st); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO exchange_bodies(id,req_head) VALUES(?,?)`, r.id, r.head); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	m, err := collectArtexSide(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != "ok" || m.Requests != 5 || m.NotFound != 2 || m.ThinkPauses2s180s != 2 || m.QuickRequests != 2 {
		t.Fatalf("metrics=%+v", m)
	}
	if m.ArtexSelfDeclareHits != 2 || m.ClientSwitches != 2 || m.TokenFollowDelayMs != nil {
		t.Fatalf("metrics=%+v", m)
	}
}

func TestCollectRuleHits(t *testing.T) {
	dir := t.TempDir()
	corpus := []string{`{"ua":"ARTEX/1.0","path":"/admin"}`}
	none, err := collectRuleHits("", corpus)
	if err != nil || none.Status != "unavailable" {
		t.Fatalf("none=%+v err=%v", none, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "indicators.json"), []byte(`{"indicators":[{"id":"ARTEX-UA","pattern":"ARTEX/1.0"},{"id":"MISS","pattern":"not-present-anywhere"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sigma-sample.yml"), []byte("title: ARTEX self declared\nmsg: \"ARTEX/1.0\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, err := collectRuleHits(dir, corpus)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Status != "ok" || hits.Count != 2 {
		t.Fatalf("hits=%+v", hits)
	}
	foundJSON := false
	for _, h := range hits.Hits {
		if h == "ARTEX-UA" {
			foundJSON = true
		}
	}
	if !foundJSON {
		t.Fatalf("expected ARTEX-UA in %v", hits.Hits)
	}
}

func TestClassifyClient(t *testing.T) {
	if got := classifyClient("norma/0.4.3"); got != "ARTEX (norma client)" {
		t.Fatalf("got %q", got)
	}
	if got := classifyClient("ARTEX/0.3.15"); got != "ARTEX (declared)" {
		t.Fatalf("got %q", got)
	}
	if got := classifyClient(""); got != "no user agent" {
		t.Fatalf("got %q", got)
	}
}
