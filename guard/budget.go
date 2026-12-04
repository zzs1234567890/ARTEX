package guard

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
)

// TaskBudget is the per-run task-level token budget (anti-honeypot P0 stage 3,
// part 2). It aggregates input+output tokens (cache traffic excluded — cached
// reads/writes are billed at a fraction and would make the ceiling meaningless)
// for ONE engine run (one runIntent or one planner.Plan):
//
//	base    = the task's cumulative llm_usage total as of run start (covers
//	          every earlier run/agent of the task, read from the DB);
//	latest  = per-agent-key cumulative usage reported by the live harness usage
//	          events (Kind:"usage" activities flow through Engine.emitActivity
//	          → Guard.AddUsage). Keyed so parallel agents of the same task
//	          don't overwrite each other's cumulative counters; entries are
//	          dropped when the run resets the budget.
//
// Enforcement lives in Guard.preToolUse: once exhausted, execution tools are
// denied while write-back tools (record_fact / report_finding / insert_assets /
// add_hint / add_task_hint) stay allowed — the model is nudged to checkpoint
// its findings and end, instead of being killed mid-flight. Planner rounds
// have no tool-hook surface, so they are counted but not gated (documented
// residual: planner token spend is small and per-round).
type TaskBudget struct {
	max  int64 // ≤0 = unlimited (budget disabled)
	base int64

	mu     sync.Mutex
	latest map[string]int64 // agent key → live session cumulative (input+output)
	hit    atomic.Bool
}

// writeBackTools stay usable after the budget is exhausted so the model can
// checkpoint findings instead of dying with them in flight.
var writeBackTools = map[string]bool{
	"record_fact":    true,
	"report_finding": true,
	"insert_assets":  true,
	"add_hint":       true,
	"add_task_hint":  true,
}

// NewTaskBudget returns a budget with the given ceiling (input+output tokens,
// cache excluded). max ≤ 0 → nil (no budget enforcement).
func NewTaskBudget(max, base int64) *TaskBudget {
	if max <= 0 {
		return nil
	}
	b := &TaskBudget{max: max, base: base, latest: map[string]int64{}}
	if base >= max {
		b.hit.Store(true)
		log.Printf("[security] 任务 token 预算已超限（起始即超）：已用 %s", b.Status())
	}
	return b
}

// AddUsage records the latest cumulative (input+output) usage of one agent
// session. cum is cumulative per session — it replaces, not adds. key exists
// to separate parallel agents of the same task (worker names; planner uses "").
func (g *Guard) AddUsage(key string, cum int64) {
	b := g.budget.Load()
	if b == nil {
		return
	}
	b.mu.Lock()
	b.latest[key] = cum
	over := b.usedLocked() >= b.max
	b.mu.Unlock()
	if over && !b.hit.Swap(true) {
		log.Printf("[security] 任务 token 预算耗尽：已用 %s — 后续仅放行写回类工具，执行类一律拒绝（软收尾）", b.Status())
	}
}

// ResetUsage drops the per-agent counters, e.g. when one agent's run ends.
func (g *Guard) ResetUsage(key string) {
	b := g.budget.Load()
	if b == nil {
		return
	}
	b.mu.Lock()
	delete(b.latest, key)
	b.mu.Unlock()
}

// SetBudget installs (nil clears) the run's budget. Called by the engine at
// run start / end; the Guard is per-task so no extra synchronization beyond
// the atomic pointer is needed.
func (g *Guard) SetBudget(b *TaskBudget) { g.budget.Store(b) }

// budgetExhausted reports whether the installed budget is spent.
func (g *Guard) budgetExhausted() bool {
	b := g.budget.Load()
	return b != nil && b.hit.Load()
}

// budgetStatus renders "used/max" for block messages; "off" when no budget.
func (g *Guard) budgetStatus() string {
	b := g.budget.Load()
	if b == nil {
		return "off"
	}
	return b.Status()
}

func (b *TaskBudget) usedLocked() int64 {
	total := b.base
	for _, v := range b.latest {
		total += v
	}
	return total
}

// Used returns the aggregated task total (base + live sessions) and the max.
func (b *TaskBudget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.usedLocked()
}

// Max returns the configured ceiling.
func (b *TaskBudget) Max() int64 { return b.max }

// Status renders a short "used/max" line for block messages and logs.
func (b *TaskBudget) Status() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fmt.Sprintf("%d/%d", b.usedLocked(), b.max)
}
