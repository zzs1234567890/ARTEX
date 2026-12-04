package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func callTool(g *Guard, tool, input string) (bool, string) {
	in, _ := json.Marshal(map[string]string{"command": input})
	b, msg, _ := g.Hooks().PreToolUse(context.Background(), tool, in)
	return b, msg
}

func TestTaskBudgetDisabled(t *testing.T) {
	if NewTaskBudget(0, 0) != nil {
		t.Fatal("max=0 must disable the budget (return nil)")
	}
	if NewTaskBudget(-5, 0) != nil {
		t.Fatal("negative max must disable the budget")
	}
}

func TestTaskBudgetNotExhaustedInitially(t *testing.T) {
	b := NewTaskBudget(1000, 500)
	if b == nil || b.hit.Load() {
		t.Fatal("base 500/1000 must not be exhausted at start")
	}
	g := New()
	g.SetBudget(b)
	if g.budgetExhausted() {
		t.Fatal("guard must report budget active, not exhausted")
	}
	// Bash 正常放行（hardpolicy 不命中）
	if ok, _ := callTool(g, "Bash", "nmap -sV 10.0.0.5"); ok {
		t.Fatal("normal tool call must pass while budget is not exhausted")
	}
}

func TestTaskBudgetBlocksExecutionKeepsWriteBack(t *testing.T) {
	b := NewTaskBudget(1000, 500) // 余量 500
	g := New()
	g.SetBudget(b)

	// worker 累计 usage 600 → 总 1100 超限
	g.AddUsage("w1", 600)
	if !g.budgetExhausted() {
		t.Fatal("budget must be exhausted after usage crosses the ceiling")
	}

	// 执行类工具全部拒绝，消息含预算状态
	ok, msg := callTool(g, "Bash", "curl http://127.0.0.1/")
	if !ok {
		t.Fatal("Bash must be blocked after budget exhaustion")
	}
	if !strings.Contains(msg, "task-token-budget") || !strings.Contains(msg, "record_fact") {
		t.Errorf("block message should mention rule and write-back tools, got %q", msg)
	}
	for _, tool := range []string{"shell_open", "WebFetch", "read_file", "add_intent"} {
		if ok, _ := callTool(g, tool, "anything"); !ok {
			t.Errorf("execution tool %s must be blocked after exhaustion", tool)
		}
	}
	// 写回类全部放行
	for _, tool := range []string{"record_fact", "report_finding", "insert_assets", "add_hint", "add_task_hint"} {
		if ok, _ := callTool(g, tool, `{"detail":"checkpoint"}`); ok {
			t.Errorf("write-back tool %s must stay allowed after exhaustion", tool)
		}
	}
	// 审计里应能找到预算拦截记录
	g.mu.Lock()
	found := false
	for _, e := range g.audit {
		if strings.Contains(e.Reason, "task-token-budget") {
			found = true
		}
	}
	g.mu.Unlock()
	if !found {
		t.Fatal("budget block must be recorded in the audit log")
	}
}

func TestTaskBudgetParallelAgentsAggregate(t *testing.T) {
	b := NewTaskBudget(1000, 0)
	g := New()
	g.SetBudget(b)
	// 两个并行 worker 各自累计 600——覆盖式更新互不覆盖对方
	g.AddUsage("w1", 600)
	g.AddUsage("w2", 600)
	if !g.budgetExhausted() {
		t.Fatal("600+600 across parallel agents must exhaust a 1000 ceiling")
	}
	if got := b.Used(); got != 1200 {
		t.Errorf("used = %d, want 1200", got)
	}
}

func TestTaskBudgetResetUsage(t *testing.T) {
	b := NewTaskBudget(1000, 0)
	g := New()
	g.SetBudget(b)
	g.AddUsage("w1", 800)
	g.ResetUsage("w1")
	if b.Used() != 0 {
		t.Errorf("after reset used = %d, want 0", b.Used())
	}
	if g.budgetExhausted() {
		t.Fatal("reset alone must not trip the budget")
	}
	// 重试（model_error 重跑）时新 session 累计重新增长
	g.AddUsage("w1", 400)
	if g.budgetExhausted() {
		t.Fatal("400 after reset must not be exhausted")
	}
}

func TestTaskBudgetBaseOnlyExhaustion(t *testing.T) {
	b := NewTaskBudget(1000, 2000) // 起始即超
	g := New()
	g.SetBudget(b)
	if !g.budgetExhausted() {
		t.Fatal("base >= max must be exhausted immediately")
	}
	if ok, _ := callTool(g, "Bash", "ls"); !ok {
		t.Fatal("Bash must be blocked when budget starts exhausted")
	}
}

func TestTaskBudgetClearedGuardPassesAll(t *testing.T) {
	b := NewTaskBudget(100, 0)
	g := New()
	g.SetBudget(b)
	g.AddUsage("w1", 200)
	g.SetBudget(nil) // run 结束清理
	if ok, _ := callTool(g, "Bash", "ls"); ok {
		t.Fatal("after SetBudget(nil) all tools must pass again")
	}
}
