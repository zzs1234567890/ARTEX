package honeydetect

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func seedLibrary(t *testing.T, content string) *Detector {
	t.Helper()
	path := t.TempDir() + "/signatures/honeypot.json"
	d := New(path) // seeds the embedded default when missing
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		// push mtime forward so the reload check sees the edit
		future := time.Now().Add(2 * time.Second)
		if err := os.Chtimes(path, future, future); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func TestDetectEmbeddedDefaults(t *testing.T) {
	d := seedLibrary(t, "") // no override → embedded defaults seeded & loaded

	// Glastopf title → title sig + body sig both hit.
	score, matches := d.Detect(200, nil, "Welcome to Glastopf", "<html>glastopf sandbox</html>")
	if score < 3 || len(matches) != 2 {
		t.Fatalf("glastopf page: expected both hits, score=%.1f matches=%d", score, len(matches))
	}

	// Generic single word (weight 0.5) alone stays under any single-product mark.
	score, _ = d.Detect(200, nil, "Security blog", "our honeypot research")
	if score != 0.5 {
		t.Fatalf("generic word alone: score=%.1f want 0.5", score)
	}

	// Regex signature (visit-logged).
	score, matches = d.Detect(200, nil, "", "Your Connection has been recorded for review.")
	if score < 1.5 || len(matches) != 1 {
		t.Fatalf("visit-logged regex: score=%.1f matches=%d", score, len(matches))
	}
	if !strings.Contains(matches[0].Snippet, "has been recorded") {
		t.Fatalf("snippet lost the match: %q", matches[0].Snippet)
	}

	// Clean page → zero.
	if score, _ := d.Detect(200, nil, "Example Domain", "nothing here"); score != 0 {
		t.Fatalf("clean page scored %.1f", score)
	}
}

func TestDetectHeadersAndStatus(t *testing.T) {
	path := t.TempDir() + "/signatures/honeypot.json"
	if err := os.MkdirAll(path[:strings.LastIndex(path, "/")], 0o755); err != nil {
		t.Fatal(err)
	}
	lib := `{"signatures":[
		{"id":"srv","product":"X","field":"header:server","pattern":"cowrie-http","weight":2},
		{"id":"anysrv","product":"X","field":"header","pattern":"honeynet","weight":1},
		{"id":"st","product":"X","field":"status","pattern":"418","weight":1}
	]}`
	if err := os.WriteFile(path, []byte(lib), 0o644); err != nil {
		t.Fatal(err)
	}
	d := New(path)
	h := http.Header{}
	h.Set("Server", "Cowrie-HTTP/1.0")
	h.Set("X-HoneyNet", "protected by honeynet")
	score, matches := d.Detect(418, h, "", "")
	if score != 4 || len(matches) != 3 {
		t.Fatalf("header/status detection: score=%.1f matches=%d want 4/3", score, len(matches))
	}
}

func TestHotReload(t *testing.T) {
	d := seedLibrary(t, "") // defaults
	score, _ := d.Detect(200, nil, "glastopf", "")
	if score == 0 {
		t.Fatal("pre-reload: default sig must hit")
	}

	// Rewrite the library to an EMPTY set → next Detect must score 0 (hot reload).
	lib := `{"signatures":[]}`
	path := d.path
	if err := os.WriteFile(path, []byte(lib), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if score, _ := d.Detect(200, nil, "glastopf", ""); score != 0 {
		t.Fatalf("hot reload to empty library must stop matching, got %.1f", score)
	}

	// Broken JSON keeps the last good (empty) set and records the error.
	if err := os.WriteFile(path, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	future2 := future.Add(2 * time.Second)
	if err := os.Chtimes(path, future2, future2); err != nil {
		t.Fatal(err)
	}
	if score, _ := d.Detect(200, nil, "anything", ""); score != 0 {
		t.Fatalf("broken file must not resurrect old sigs, got %.1f", score)
	}
	if d.LastError() == nil {
		t.Fatal("broken library must surface via LastError")
	}
}

func TestSeedMissingFile(t *testing.T) {
	path := t.TempDir() + "/signatures/honeypot.json"
	d := New(path)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("missing library must be seeded from embedded defaults: %v", err)
	}
	score, _ := d.Detect(200, nil, "Glastopf", "")
	if score == 0 {
		t.Fatal("seeded defaults should match glastopf title")
	}
}
