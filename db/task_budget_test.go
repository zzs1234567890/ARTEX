package db

import (
	"testing"
)

// TestTaskBudgetRoundTrip pins the per-task token budget override column:
// create with an explicit ceiling, read it back, patch it up/down, and clear it
// (0 = follow the global setting). Negative values normalize to 0 at creation.
func TestTaskBudgetRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("budget roundtrip", "verify per-task token budget", TaskCreateOptions{
		Name:          "budget-task",
		MaxTaskTokens: 5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	if task.MaxTaskTokens != 5000 {
		t.Fatalf("created task MaxTaskTokens = %d, want 5000", task.MaxTaskTokens)
	}

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.MaxTaskTokens != 5000 {
		t.Fatalf("GetTask MaxTaskTokens = %+v, want 5000", got)
	}

	// Patch to a new explicit ceiling.
	if _, err := d.UpdateTask(task.ID, TaskPatch{MaxTaskTokens: int64Ptr(8000)}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.MaxTaskTokens != 8000 {
		t.Fatalf("after patch MaxTaskTokens = %+v, want 8000", got)
	}

	// Clear (0 = follow global) and negative-normalize on create.
	if _, err := d.UpdateTask(task.ID, TaskPatch{MaxTaskTokens: int64Ptr(0)}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.MaxTaskTokens != 0 {
		t.Fatalf("after clear MaxTaskTokens = %+v, want 0", got)
	}

	neg, err := d.CreateTaskWithOptions("budget normalize", "negative input becomes 0", TaskCreateOptions{
		Name:          "budget-neg",
		MaxTaskTokens: -100,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, neg.ID) }()
	if neg.MaxTaskTokens != 0 {
		t.Fatalf("negative creation normalized to %d, want 0", neg.MaxTaskTokens)
	}

	// Patch with nil must not touch the column.
	if _, err := d.UpdateTask(task.ID, TaskPatch{Name: strPtr("renamed")}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.MaxTaskTokens != 0 || got.Name != "renamed" {
		t.Fatalf("nil patch must not alter budget/name: %+v", got)
	}
}

func int64Ptr(v int64) *int64 { return &v }
func strPtr(v string) *string { return &v }
