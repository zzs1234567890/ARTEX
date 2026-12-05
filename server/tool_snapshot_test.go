package server

import (
	"context"
	"errors"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// namedTool wraps a real CoreTool with a custom name so we can simulate a
// tool that was added AFTER the snapshot was taken (the v8-C compatibility
// requirement: a future tool must survive the degraded path).
type namedTool struct {
	actool.CoreTool
	name string
}

func (n namedTool) Name() string { return n.name }

func testBase() []actool.CoreTool {
	return []actool.CoreTool{
		actool.NewBash(),
		actool.NewRead(),
		actool.NewWrite(),
	}
}

func testRowsBashDisabled(agentKey string) []*db.Tool {
	return []*db.Tool{
		{Key: "Bash", Enabled: false, Agents: []string{agentKey}},
		{Key: "Read", Enabled: true, Agents: []string{agentKey}},
		{Key: "Write", Enabled: true, Agents: []string{agentKey}},
	}
}

func clearSnapshot(agentKey string) {
	toolSnapMu.Lock()
	delete(toolSnaps, agentKey)
	toolSnapMu.Unlock()
}

// TestListToolsFailureFailsClosed is the plan §34.4 mandated test. A tool the
// DB disabled must NOT be resurrected when ListTools errors, while every tool
// the DB allowed — plus any tool added after the snapshot — stays available.
func TestListToolsFailureFailsClosed(t *testing.T) {
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	key := "v8c-fail-closed"
	clearSnapshot(key)
	t.Cleanup(func() { clearSnapshot(key) })

	// makeToolResolve reuses the input slice's backing array (tools[:0:0], as in
	// the original assembly code), so each parse must get a fresh base.
	freshBase := func() []actool.CoreTool {
		return append(testBase(), namedTool{CoreTool: actool.NewSleep(), name: "FutureMCPTool"})
	}
	good := func() ([]*db.Tool, error) { return testRowsBashDisabled(key), nil }

	// 1) successful parse establishes the deny snapshot (Bash dropped).
	r := makeToolResolve(nil, nil, "", good)
	first := names(r(context.Background(), key, freshBase()))
	if _, ok := first["Bash"]; ok {
		t.Fatal("Bash should be dropped by DB row even on success")
	}
	if s := snapshotFor(key); s == nil || !s.denied["Bash"] {
		t.Fatalf("deny snapshot missing Bash: %+v", s)
	}

	// 2) ListTools now fails → degraded path replays the deny decision.
	bad := func() ([]*db.Tool, error) { return nil, errors.New("simulated tools-table outage") }
	r = makeToolResolve(nil, nil, "", bad)
	got := names(r(context.Background(), key, freshBase()))

	if _, ok := got["Bash"]; ok {
		t.Error("FAIL-OPEN: disabled Bash resurrected on ListTools error")
	}
	for _, want := range []string{"Read", "Write", "FutureMCPTool"} {
		if _, ok := got[want]; !ok {
			t.Errorf("degraded set lost %q (pentest chain / future tool must survive)", want)
		}
	}
}

// TestDegradeWithoutSnapshot verifies the cold-boot trade-off: with no verified
// snapshot we keep the live base rather than shrinking to a code-only minimal
// set (which would strip domain tools and break the pentest chain, §34.6).
func TestDegradeWithoutSnapshot(t *testing.T) {
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	key := "v8c-cold-boot"
	clearSnapshot(key)
	t.Cleanup(func() { clearSnapshot(key) })

	base := testBase()
	bad := func() ([]*db.Tool, error) { return nil, errors.New("cold boot outage") }
	got := names(makeToolResolve(nil, nil, "", bad)(context.Background(), key, base))
	if len(got) != len(base) {
		t.Errorf("cold-boot degrade changed tool count: got %d want %d", len(got), len(base))
	}
	for _, t0 := range base {
		if _, ok := got[t0.Name()]; !ok {
			t.Errorf("cold-boot degrade lost %q", t0.Name())
		}
	}
}

// TestEmptyTableDoesNotWipeSnapshot: an empty result (e.g. accidental TRUNCATE)
// must not clear the verified deny decisions — only a non-empty successful read
// refreshes them. Otherwise a truncated table would resurrect disabled tools.
func TestEmptyTableDoesNotWipeSnapshot(t *testing.T) {
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	key := "v8c-empty-table"
	clearSnapshot(key)
	t.Cleanup(func() { clearSnapshot(key) })

	good := func() ([]*db.Tool, error) { return testRowsBashDisabled(key), nil }
	makeToolResolve(nil, nil, "", good)(context.Background(), key, testBase())

	empty := func() ([]*db.Tool, error) { return []*db.Tool{}, nil }
	makeToolResolve(nil, nil, "", empty)(context.Background(), key, testBase())
	if s := snapshotFor(key); s == nil || !s.denied["Bash"] {
		t.Fatalf("empty table wiped the deny snapshot: %+v", s)
	}

	bad := func() ([]*db.Tool, error) { return nil, errors.New("outage") }
	got := names(makeToolResolve(nil, nil, "", bad)(context.Background(), key, testBase()))
	if _, ok := got["Bash"]; ok {
		t.Error("disabled Bash resurrected after empty-table refresh + outage")
	}
}

// TestComputeDenied mirrors the success-path drop rule: disabled OR unbound.
func TestComputeDenied(t *testing.T) {
	rows := []*db.Tool{
		{Key: "a", Enabled: true, Agents: []string{"worker"}},
		{Key: "b", Enabled: false, Agents: []string{"worker"}},
		{Key: "c", Enabled: true, Agents: []string{"planner"}},
		{Key: "d", Enabled: true, Agents: []string{}},
	}
	got := computeDenied(rows, "worker")
	for _, key := range []string{"b", "c", "d"} {
		if !got[key] {
			t.Errorf("computeDenied missing %q", key)
		}
	}
	if got["a"] {
		t.Error("computeDenied wrongly denies enabled+bound tool a")
	}
}
