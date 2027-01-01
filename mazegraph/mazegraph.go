// Package mazegraph implements §41.3.2 (反蜜罐二开规划 v14 / P1):
// passive, read-only "lead-chain topology" analysis for maze-type honeypots
// (tarpits). Where mazedetect looks at static cross-endpoint shape,
// mazegraph looks at the shape of the exploration path itself:
// a long, nearly linear chain of fresh assets with zero confirmed yield and
// recurring "one step short" / generic-credential evidence.
//
// Discipline (§41.5 / §41.8):
//   - Pure function over already-persisted graph/evidence data. No network,
//     no DB, no clock, no mutation of exploration_nodes.
//   - Never probes credentials: only reported credential evidence is counted.
//   - Topology alone never produces high confidence; it emits medium and
//     leaves disposition to the existing offline verification loop.
package mazegraph

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/mazedetect"
)

const (
	Version = 1

	MinTaskAssets   = 3     // 任务资产 ≥3
	MinChainLength  = 8     // L ≥ 8
	MaxBranching    = 1.15  // B ≤ 1.15
	MinTruncations  = 2     // T ≥ 2
	MinGeneralizing = 0.60  // G ≥ 0.60
	MinSettled      = 8     // 排除刚创建、尚未核验的任务

	MaxPathNodes    = 64
	MaxEvidenceText = 1024
	MaxSignals      = 16
	maxDFSSteps     = 20000
)

// Node is one exploration_nodes row. Payload is inspected only boundedly for
// structural "one step short" markers.
type Node struct {
	ID      int64
	Kind    string // begin/goal/intent/fact/finding/hint/digest
	State   string
	Payload json.RawMessage
}

// Edge is one exploration_edges row.
type Edge struct {
	Src int64
	Dst int64
	Rel string
}

// Asset is one task-reachable asset. Host and Title are normalized for loop
// detection; Port/Scheme identify the concrete endpoint where the signal lands.
type Asset struct {
	ID     int64
	Host   string
	Title  string
	URL    string
	Port   int
	Scheme string
}

// Anchor is one exploration_anchors row linking a node to an asset.
type Anchor struct {
	NodeID  int64
	AssetID int64
}

// CredentialReport is one already-reported credential observation. Key must be
// an opaque identifier (hash/key name), never a live secret value.
type CredentialReport struct {
	Key   string
	Host  string
	Valid bool
}

// EvidenceText is a bounded passive text/metadata snippet associated with a
// node and/or host, used only for structural truncation markers.
type EvidenceText struct {
	NodeID    int64
	Host      string
	Text      string
	Truncated bool // explicit structured truncation flag (activity.metadata)
}

// Graph is the complete read-only input for one task.
type Graph struct {
	TaskAssets  int // number of task-authorized assets (assets.task_ids ∪ task_asset_links)
	Nodes       []Node
	Edges       []Edge
	Assets      []Asset
	Anchors     []Anchor
	Credentials       []CredentialReport
	Evidence          []EvidenceText
	ConfirmedFindings []int64 // node IDs marked confirmed in findings (authoritative)
}

// Metrics holds the six §41.3.2 indicators plus deterministic digest/WouldEmit.
type Metrics struct {
	L                     int      // longest "lead → intent → fresh asset" chain length
	B                     float64  // average out-degree of intent nodes
	C                     float64  // confirmed fact/finding ÷ added intents
	T                     int      // "one step short" structural count
	G                     float64  // credential generalization rate
	R                     float64  // loop rate (new asset pointing at a seen host/title bucket)
	Intents               int
	SettledIntents        int
	Confirmed             int
	CredentialTotal       int
	CredentialGeneralized int
	ChainNodes            []int64 // longest chain's intent node IDs, in order
	ChainAssets           []int64 // longest chain's asset IDs, in order
	Digest                string
	WouldEmit             bool
	Confidence            string
}

var truncationMarkers = regexp.MustCompile(`(?i)\btruncat(?:ed|ion|ing)\b|\bpartial\s+(?:response|result|data|content|payload|list|output|record|view)\b|\bfragment(?:ed|s)?\b|\bshard(?:s|ed)?\b|\bnext[- ]step\b|\bone\s+more\s+(?:step|round|request|hop|query)\b|\bdiffers?\s+(?:on|at)\s+(?:the\s+)?next\b`)

func chainRel(rel string) bool {
	switch rel {
	case "spawns", "derived_from", "yields":
		return true
	}
	return false
}

func settledState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	}
	return false
}

func normHost(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	return strings.TrimSuffix(v, ".")
}

func normKey(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

// Analyze computes the topology metrics and decides whether the §41.3.2
// registration gate is met. It never depends on wall-clock time or row order.
func Analyze(g Graph) *Metrics {
	m := &Metrics{Confidence: "medium"}
	nodes := make(map[int64]Node, len(g.Nodes))
	intents := make([]int64, 0, len(g.Nodes))
	settled := 0
	for _, n := range g.Nodes {
		if _, dup := nodes[n.ID]; dup {
			continue
		}
		nodes[n.ID] = n
		if n.Kind == "intent" {
			intents = append(intents, n.ID)
			if settledState(n.State) {
				settled++
			}
		}
	}
	sort.Slice(intents, func(i, j int) bool { return intents[i] < intents[j] })
	m.Intents = len(intents)
	m.SettledIntents = settled
	confirmedIDs := make(map[int64]bool, len(g.ConfirmedFindings)+len(g.Nodes))
	for _, n := range g.Nodes {
		if (n.Kind == "fact" || n.Kind == "finding") && n.State == "confirmed" {
			confirmedIDs[n.ID] = true
		}
	}
	for _, id := range g.ConfirmedFindings {
		confirmedIDs[id] = true
	}
	m.Confirmed = len(confirmedIDs)
	if m.Intents > 0 {
		m.C = float64(m.Confirmed) / float64(m.Intents)
	}

	// Intent→intent chain edges (deduplicated, sorted).
	adj := make(map[int64][]int64, len(intents))
	out := 0
	seenEdge := make(map[[2]int64]bool)
	for _, e := range g.Edges {
		if !chainRel(e.Rel) {
			continue
		}
		sn, ok1 := nodes[e.Src]
		dn, ok2 := nodes[e.Dst]
		if !ok1 || !ok2 || sn.Kind != "intent" || dn.Kind != "intent" {
			continue
		}
		k := [2]int64{e.Src, e.Dst}
		if seenEdge[k] {
			continue
		}
		seenEdge[k] = true
		adj[e.Src] = append(adj[e.Src], e.Dst)
		out++
	}
	for k := range adj {
		sort.Slice(adj[k], func(i, j int) bool { return adj[k][i] < adj[k][j] })
	}
	if m.Intents > 0 {
		m.B = float64(out) / float64(m.Intents)
	}

	assets := make(map[int64]Asset, len(g.Assets))
	for _, a := range g.Assets {
		assets[a.ID] = a
	}
	byNode := make(map[int64][]int64, len(g.Anchors))
	for _, a := range g.Anchors {
		if _, ok := nodes[a.NodeID]; !ok {
			continue
		}
		if _, ok := assets[a.AssetID]; !ok {
			continue
		}
		byNode[a.NodeID] = append(byNode[a.NodeID], a.AssetID)
	}
	for k := range byNode {
		sort.Slice(byNode[k], func(i, j int) bool { return byNode[k][i] < byNode[k][j] })
	}

	// Longest simple intent path counted by distinct fresh assets anchored to it.
	dfs := pathSearch{
		adj:    adj,
		byNode: byNode,
		best:   bestPath{score: -1},
	}
	steps := 0
	for _, start := range intents {
		if steps >= maxDFSSteps {
			break
		}
		dfs.walk(start, &steps)
	}
	if dfs.best.score >= 0 {
		m.L = dfs.best.score
		m.ChainNodes = dfs.best.nodes
		m.ChainAssets = dfs.best.assets
	}
	if m.L > MaxPathNodes {
		m.L = MaxPathNodes
	}

	// R: loop rate over the winning chain (host / title bucket repeats).
	if len(m.ChainAssets) > 0 {
		seenHost := make(map[string]bool)
		seenTitle := make(map[string]bool)
		loops := 0
		for _, id := range m.ChainAssets {
			a := assets[id]
			h := normHost(a.Host)
			t := mazedetect.TitleBucket(a.Title)
			loop := (h != "" && seenHost[h]) || (t != "" && seenTitle[t])
			if loop {
				loops++
			}
			if h != "" {
				seenHost[h] = true
			}
			if t != "" {
				seenTitle[t] = true
			}
		}
		m.R = float64(loops) / float64(len(m.ChainAssets))
	}

	// T: "one step short" structural markers, de-duplicated per node/host.
	m.T = countTruncations(g.Evidence, g.Nodes)

	// G: reported credentials valid on >1 host ÷ reported credentials used.
	m.G, m.CredentialTotal, m.CredentialGeneralized = credentialGeneralization(g.Credentials)

	m.Digest = digest(g.TaskAssets, *m)
	m.WouldEmit = g.TaskAssets >= MinTaskAssets &&
		m.L >= MinChainLength &&
		m.B <= MaxBranching &&
		m.Confirmed == 0 &&
		m.SettledIntents >= MinSettled &&
		(m.T >= MinTruncations || m.G >= MinGeneralizing)
	return m
}

type bestPath struct {
	score  int
	nodes  []int64
	assets []int64
}

type pathSearch struct {
	adj    map[int64][]int64
	byNode map[int64][]int64
	best   bestPath
}

func (p *pathSearch) walk(nodeID int64, steps *int) {
	*steps++
	if *steps > maxDFSSteps {
		return
	}
	state := pathState{
		seenN:  map[int64]bool{nodeID: true},
		seenA:  make(map[int64]bool),
		nodes:  []int64{nodeID},
		assets: nil,
	}
	p.extend(state, steps)
}

type pathState struct {
	nodes  []int64
	assets []int64
	seenN  map[int64]bool
	seenA  map[int64]bool
}

func (p *pathSearch) extend(s pathState, steps *int) {
	for _, a := range p.byNode[s.nodes[len(s.nodes)-1]] {
		if s.seenA[a] {
			continue
		}
		s.seenA[a] = true
		s.assets = append(s.assets, a)
	}
	n := len(s.assets)
	if n > MaxPathNodes {
		n = MaxPathNodes
	}
	if n > p.best.score || (n == p.best.score && betterPath(s.nodes, p.best.nodes)) {
		p.best = bestPath{
			score:  n,
			nodes:  append([]int64(nil), s.nodes...),
			assets: append([]int64(nil), s.assets...),
		}
	}
	if len(s.nodes) >= MaxPathNodes || *steps >= maxDFSSteps || n >= MaxPathNodes {
		return
	}
	for _, next := range p.adj[s.nodes[len(s.nodes)-1]] {
		if s.seenN[next] {
			continue
		}
		*steps++
		if *steps > maxDFSSteps {
			return
		}
		child := pathState{
			nodes:  append(append([]int64(nil), s.nodes...), next),
			assets: append([]int64(nil), s.assets...),
			seenN:  copySet(s.seenN, next),
			seenA:  copySet(s.seenA, 0),
		}
		p.extend(child, steps)
		if *steps >= maxDFSSteps {
			return
		}
	}
}

func copySet(in map[int64]bool, add int64) map[int64]bool {
	out := make(map[int64]bool, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	if add > 0 {
		out[add] = true
	}
	return out
}

func betterPath(a, b []int64) bool {
	if len(b) == 0 {
		return true
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

func countTruncations(ev []EvidenceText, nodes []Node) int {
	seen := make(map[string]bool)
	nodeKind := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		nodeKind[n.ID] = n.Kind
	}
	for _, e := range ev {
		if e.NodeID > 0 && nodeKind[e.NodeID] == "digest" {
			continue // cold digest summaries are not new evidence
		}
		hit := e.Truncated
		text := e.Text
		if len(text) > MaxEvidenceText {
			text = text[:MaxEvidenceText]
		}
		if !hit && truncationMarkers.MatchString(text) {
			hit = true
		}
		if !hit {
			continue
		}
		key := ""
		if e.NodeID > 0 {
			key = "n:" + strconv.FormatInt(e.NodeID, 10)
		} else if h := normHost(e.Host); h != "" {
			key = "h:" + h
		} else {
			sum := sha1.Sum([]byte(text))
			key = "t:" + hex.EncodeToString(sum[:])[:12]
		}
		seen[key] = true
	}
	n := len(seen)
	if n > MaxSignals {
		n = MaxSignals
	}
	return n
}

func credentialGeneralization(creds []CredentialReport) (rate float64, total, generalized int) {
	type agg struct {
		validHosts map[string]bool
	}
	byKey := make(map[string]*agg)
	for _, c := range creds {
		k := normKey(c.Key)
		h := normHost(c.Host)
		if k == "" || h == "" {
			continue
		}
		if byKey[k] == nil {
			byKey[k] = &agg{validHosts: make(map[string]bool)}
		}
		if c.Valid {
			byKey[k].validHosts[h] = true
		}
	}
	total = len(byKey)
	if total == 0 {
		return 0, 0, 0
	}
	for _, a := range byKey {
		if len(a.validHosts) > 1 {
			generalized++
		}
	}
	return float64(generalized) / float64(total), total, generalized
}

// digest is stable across runs and clock changes: metric buckets plus the
// sorted hashes of at most 32 chain node IDs. Prefix "t1:" separates it from
// §40's shape digest so the two signals never share an identity.
func digest(taskAssets int, m Metrics) string {
	ids := append([]int64(nil), m.ChainNodes...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) > 32 {
		ids = ids[:32]
	}
	hashes := make([]string, 0, len(ids))
	for _, id := range ids {
		sum := sha1.Sum([]byte("node:" + strconv.FormatInt(id, 10)))
		hashes = append(hashes, hex.EncodeToString(sum[:])[:12])
	}
	sort.Strings(hashes)
	base := fmt.Sprintf("alg=1|assets=%d|L=%d|B=%d|C=%d|T=%d|G=%d|R=%d|S=%d|nodes=%s",
		taskAssets, m.L, bucket(m.B), bucket(m.C), m.T, bucket(m.G), bucket(m.R),
		m.SettledIntents, strings.Join(hashes, ","))
	sum := sha1.Sum([]byte(base))
	return "t1:" + hex.EncodeToString(sum[:])[:12]
}

func bucket(v float64) int {
	if v < 0 {
		return 0
	}
	return int(v*20 + 0.5)
}
