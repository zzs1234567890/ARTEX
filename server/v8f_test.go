package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------- F-07: workspace symlink boundary ----------

func TestSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	s := &Server{m: &Manager{dir: root}}

	// baseline: an ordinary path inside the root stays accepted (no collateral).
	want := filepath.Join(root, "sub", "file.txt")
	if abs, ok := s.wsResolveChecked("sub/file.txt"); !ok || abs != want {
		t.Fatalf("normal path rejected: abs=%q ok=%v want=%q", abs, ok, want)
	}

	link := filepath.Join(root, "linkout")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("directory symlink not permitted in this environment: %v", err)
	}

	// A write through a parent symlink to a directory outside the root must fail.
	if _, ok := s.wsResolveChecked("linkout/evil.txt"); ok {
		t.Fatal("symlink escape accepted: root/linkout -> outside for a new file")
	}
	// The symlink itself as a write/delete target must fail too.
	if _, ok := s.wsResolveChecked("linkout"); ok {
		t.Fatal("symlink pointing outside accepted as a direct write target")
	}

	// A symlink that stays inside the root must still work (legit workspace links).
	inside := filepath.Join(root, "inside")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	inLink := filepath.Join(root, "linkin")
	if err := os.Symlink(inside, inLink); err != nil {
		t.Skipf("internal symlink not permitted: %v", err)
	}
	if _, ok := s.wsResolveChecked("linkin/file.txt"); !ok {
		t.Fatal("internal symlink rejected — regression on legitimate workspace links")
	}
}

// TestSymlinkBoundaryWithInjectedResolver verifies the exact escape decision
// without needing the Windows symlink privilege: the resolver is injected to
// report "root/linkout resolves outside root" and "root/linkin resolves inside".
func TestSymlinkBoundaryWithInjectedResolver(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	s := &Server{m: &Manager{dir: root}}

	orig := evalSymlinks
	t.Cleanup(func() { evalSymlinks = orig })
	linkOut := filepath.Join(root, "linkout")
	linkIn := filepath.Join(root, "linkin")
	evalSymlinks = func(p string) (string, error) {
		if p == linkOut || strings.HasPrefix(p, linkOut+string(os.PathSeparator)) {
			return filepath.Join(outside, "escaped-target"), nil // points OUTSIDE the root
		}
		if p == linkIn || strings.HasPrefix(p, linkIn+string(os.PathSeparator)) {
			return filepath.Join(root, "inside", "same-root-target"), nil // stays INSIDE
		}
		return p, nil // ordinary paths resolve to themselves
	}

	if abs, ok := s.wsResolveChecked("sub/file.txt"); !ok || abs != filepath.Join(root, "sub", "file.txt") {
		t.Fatalf("normal path rejected: abs=%q ok=%v", abs, ok)
	}
	if _, ok := s.wsResolveChecked("linkout/evil.txt"); ok {
		t.Fatal("escape via parent symlink accepted")
	}
	if _, ok := s.wsResolveChecked("linkout"); ok {
		t.Fatal("escape via direct symlink target accepted")
	}
	if _, ok := s.wsResolveChecked("linkin/file.txt"); !ok {
		t.Fatal("internal symlink rejected — collateral damage")
	}
}

func TestPathWithin(t *testing.T) {
	if !pathWithin("C:\\Work", "C:\\work\\Sub") {
		t.Fatal("case-insensitive containment failed (Windows)")
	}
	if pathWithin("C:\\Work", "C:\\WorkEvil\\x") {
		t.Fatal("sibling prefix falsely treated as inside")
	}
	if !pathWithin("C:\\Work", "C:\\Work") {
		t.Fatal("root itself must count as inside")
	}
}

// ---------- F-08: steer flood limits ----------

func TestSteerFlood(t *testing.T) {
	e := NewEngine(nil)
	_, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	const id int64 = 9001
	e.registerWork(id, cancel)
	defer func() { _, done := e.detachWork(id); done(nil) }()

	if err := e.SteerWork(id, "   "); err == nil {
		t.Fatal("empty steer accepted")
	}

	// Oversized: truncate on rune boundary (never reject a legitimate correction).
	long := strings.Repeat("中", maxSteerRunes+50)
	if err := e.SteerWork(id, long); err != nil {
		t.Fatal(err)
	}
	msg, ok := e.drainSteer(id)
	if !ok || len([]rune(msg)) != maxSteerRunes {
		t.Fatalf("truncation failed: runes=%d ok=%v", len([]rune(msg)), ok)
	}

	// Rate limit: an immediate second steer for the SAME intent is refused.
	if err := e.SteerWork(id, "rapid-second"); err == nil {
		t.Fatal("rapid second steer accepted (rate limit not enforced)")
	}
	// After the interval it is accepted again.
	e.steerMu.Lock()
	e.steerLast[id] = time.Now().Add(-2 * time.Second)
	e.steerMu.Unlock()
	if err := e.SteerWork(id, "third"); err != nil {
		t.Fatalf("steer after interval refused: %v", err)
	}

	// Per-intent isolation: another work isn't throttled by id's rate slot.
	const id2 int64 = 9002
	_, cancel2 := context.WithCancelCause(context.Background())
	defer cancel2(nil)
	e.registerWork(id2, cancel2)
	defer func() { _, done := e.detachWork(id2); done(nil) }()
	if err := e.SteerWork(id2, "other-work"); err != nil {
		t.Fatalf("per-intent isolation broken: %v", err)
	}

	// Queue cap: overflow drops the OLDEST, keeps the freshest corrections.
	for n := 0; n < maxSteerQueue+3; n++ {
		e.steerMu.Lock()
		e.steerLast[id] = time.Now().Add(-2 * time.Second) // reset rate slot
		e.steerMu.Unlock()
		if err := e.SteerWork(id, fmt.Sprintf("queued-%d", n)); err != nil {
			t.Fatal(err)
		}
	}
	e.steerMu.Lock()
	qLen := len(e.steerBox[id])
	e.steerMu.Unlock()
	if qLen != maxSteerQueue {
		t.Fatalf("queue cap failed: len=%d want=%d", qLen, maxSteerQueue)
	}
	first, ok := e.drainSteer(id)
	if !ok || first != "queued-3" {
		t.Fatalf("oldest not dropped as expected: first=%q ok=%v", first, ok)
	}
	for n := 4; n < maxSteerQueue+3; n++ {
		got, ok := e.drainSteer(id)
		if !ok || got != fmt.Sprintf("queued-%d", n) {
			t.Fatalf("FIFO order broken at %d: got=%q ok=%v", n, got, ok)
		}
	}
}

