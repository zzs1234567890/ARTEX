package mazegraph

import (
	"fmt"
	"math"
	"testing"
)

// linearGraph builds a clean linear lead chain: n intents, n distinct assets,
// all intents settled, no confirmed findings, no truncation evidence.
func linearGraph(n int) Graph {
	g := Graph{TaskAssets: n}
	for i := 1; i <= n; i++ {
		id := int64(100 + i)
		aid := int64(1000 + i)
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "intent", State: "done"})
		g.Assets = append(g.Assets, Asset{
			ID: aid, Host: fmt.Sprintf("host-%d.example", i),
			Title: word(i) + " " + word(i+64), Port: 443, Scheme: "https",
		})
		g.Anchors = append(g.Anchors, Anchor{NodeID: id, AssetID: aid})
		if i > 1 {
			g.Edges = append(g.Edges, Edge{Src: int64(100 + i - 1), Dst: id, Rel: "spawns"})
		}
	}
	return g
}

// word maps a positive integer to a distinct lowercase letter word so that
// TitleBucket (first two letter words, digits dropped) stays distinct.
func word(i int) string {
	var buf []byte
	for i > 0 {
		i--
		buf = append(buf, byte('a'+i%26))
		i /= 26
	}
	for l, r := 0, len(buf)-1; l < r; l, r = l+1, r-1 {
		buf[l], buf[r] = buf[r], buf[l]
	}
	return string(buf)
}

func truncEvidence(n int) []EvidenceText {
	out := make([]EvidenceText, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, EvidenceText{
			NodeID: int64(100 + i),
			Text:   "worker noted partial response and next-step hint",
		})
	}
	return out
}

func TestPositiveLinearChainWithTruncation(t *testing.T) {
	g := linearGraph(10)
	g.Evidence = truncEvidence(2)
	m := Analyze(g)
	if !m.WouldEmit {
		t.Fatalf("expected maze_topology hit, got %+v", m)
	}
	if m.Confidence != "medium" {
		t.Fatalf("topology must stay medium, got %s", m.Confidence)
	}
	if m.L != 10 || m.Intents != 10 || m.SettledIntents != 10 {
		t.Fatalf("unexpected chain/intents: %+v", m)
	}
	if math.Abs(m.B-0.9) > 1e-9 {
		t.Fatalf("B want 0.9 (9 edges / 10 intents), got %.3f", m.B)
	}
	if m.C != 0 || m.T != 2 || m.G != 0 || m.R != 0 {
		t.Fatalf("unexpected indicators: C=%.2f T=%d G=%.2f R=%.2f", m.C, m.T, m.G, m.R)
	}
	if m.Digest == "" || len(m.ChainAssets) != 10 || len(m.ChainNodes) != 10 {
		t.Fatalf("digest/chain missing: %+v", m)
	}
}

func TestPositiveLinearChainWithGeneralizedCredentials(t *testing.T) {
	g := linearGraph(10)
	// 3 reported credentials; 2 valid on >1 host → G = 2/3 ≥ 0.6
	g.Credentials = []CredentialReport{
		{Key: "sha1:aaa", Host: "host-1.example", Valid: true},
		{Key: "sha1:aaa", Host: "host-4.example", Valid: true},
		{Key: "sha1:bbb", Host: "host-2.example", Valid: true},
		{Key: "sha1:bbb", Host: "host-7.example", Valid: true},
		{Key: "sha1:ccc", Host: "host-3.example", Valid: true},
	}
	m := Analyze(g)
	if !m.WouldEmit {
		t.Fatalf("expected G-driven hit, got %+v", m)
	}
	if m.T != 0 || m.G < 0.6-1e-9 || m.CredentialTotal != 3 || m.CredentialGeneralized != 2 {
		t.Fatalf("unexpected G metrics: %+v", m)
	}
}

func TestNegativeCases(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Graph)
	}{
		{"high branching", func(g *Graph) {
			// First 5 intents each have 2 extra successors → B = 19/10 = 1.9.
			for i := 1; i <= 5; i++ {
				src := int64(100 + i)
				g.Edges = append(g.Edges,
					Edge{Src: src, Dst: src + 3, Rel: "spawns"},
					Edge{Src: src, Dst: src + 4, Rel: "spawns"})
			}
		}},
		{"confirmed yield", func(g *Graph) {
			g.Nodes = append(g.Nodes, Node{ID: 9001, Kind: "finding", State: "confirmed"})
		}},
		{"short chain", func(g *Graph) {
			short := linearGraph(7)
			short.Evidence = truncEvidence(3)
			*g = short
		}},
		{"no truncation and no credential generalization", func(g *Graph) {
			g.Evidence = nil
		}},
		{"isolated nodes", func(g *Graph) {
			*g = Graph{TaskAssets: 5}
			for i := 1; i <= 5; i++ {
				g.Nodes = append(g.Nodes, Node{ID: int64(i), Kind: "intent", State: "done"})
			}
			g.Evidence = truncEvidence(3)
		}},
		{"empty graph", func(g *Graph) { *g = Graph{} }},
		{"unsettled just-created task", func(g *Graph) {
			for i := range g.Nodes {
				g.Nodes[i].State = "open"
			}
		}},
		{"too few task assets", func(g *Graph) {
			g.TaskAssets = 2
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := linearGraph(10)
			g.Evidence = truncEvidence(2)
			tc.mutate(&g)
			if m := Analyze(g); m.WouldEmit {
				t.Fatalf("must not emit for %s: %+v", tc.name, m)
			}
		})
	}
}

func TestDigestStableAndClockFree(t *testing.T) {
	g := linearGraph(10)
	g.Evidence = truncEvidence(3)
	a := Analyze(g)
	// Reordering evidence/edges/assets and rewriting free text must not change digest.
	g2 := linearGraph(10)
	for i, j := 0, len(g2.Edges)-1; i < j; i, j = i+1, j-1 {
		g2.Edges[i], g2.Edges[j] = g2.Edges[j], g2.Edges[i]
	}
	g2.Evidence = []EvidenceText{
		{NodeID: 103, Text: "truncated at the end of the fragment"},
		{NodeID: 101, Truncated: true},
		{NodeID: 105, Text: "shard 2/2, next-step needed"},
	}
	b := Analyze(g2)
	if a.Digest != b.Digest {
		t.Fatalf("digest changed: %s vs %s", a.Digest, b.Digest)
	}
	// Changing chain node IDs must change digest.
	g3 := linearGraph(10)
	g3.Nodes[3].ID = 777
	g3.Edges[2].Dst = 777
	g3.Edges[3].Src = 777
	g3.Anchors[3].NodeID = 777
	c := Analyze(g3)
	if c.Digest == a.Digest {
		t.Fatal("digest must reflect chain node identity")
	}
}

func TestTruncationDeduplicationAndCap(t *testing.T) {
	ev := []EvidenceText{
		{NodeID: 101, Text: "truncated"},
		{NodeID: 101, Text: "partial response, next-step"},
		{NodeID: 101, Truncated: true},
		{Host: "h1.example", Text: "fragment"},
		{Host: "h1.example", Text: "shard"},
		{Host: "h2.example", Text: "one more step"},
	}
	// 101 + h1 + h2 = 3 distinct keys
	if got := countTruncations(ev, nil); got != 3 {
		t.Fatalf("dedup want 3, got %d", got)
	}
	// Digest nodes are not evidence.
	if got := countTruncations([]EvidenceText{{NodeID: 9, Truncated: true}},
		[]Node{{ID: 9, Kind: "digest"}}); got != 0 {
		t.Fatalf("digest nodes must be excluded, got %d", got)
	}
	// Cap at MaxSignals.
	many := make([]EvidenceText, 0, 40)
	for i := 1; i <= 40; i++ {
		many = append(many, EvidenceText{NodeID: int64(i), Truncated: true})
	}
	if got := countTruncations(many, nil); got != MaxSignals {
		t.Fatalf("cap want %d, got %d", MaxSignals, got)
	}
}

func TestLoopRateAndCredentialInvalid(t *testing.T) {
	g := linearGraph(10)
	// Make assets 2..10 loop back to host-1 and the same title bucket.
	for i := 2; i <= 10; i++ {
		g.Assets[i-1].Host = "host-1.example"
		g.Assets[i-1].Title = "Portal 1"
	}
	g.Evidence = truncEvidence(2)
	m := Analyze(g)
	if math.Abs(m.R-0.9) > 1e-9 {
		t.Fatalf("R want 0.9, got %.3f", m.R)
	}
	// Invalid credential reports do not count as valid generalization.
	g2 := linearGraph(10)
	g2.Credentials = []CredentialReport{
		{Key: "k1", Host: "h1", Valid: true},
		{Key: "k1", Host: "h2", Valid: false},
	}
	m2 := Analyze(g2)
	if m2.G != 0 || m2.CredentialTotal != 1 || m2.CredentialGeneralized != 0 {
		t.Fatalf("invalid credential must not generalize: %+v", m2)
	}
}
