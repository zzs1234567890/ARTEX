package db

import (
	"testing"
)

func testDBHash(t *testing.T) *DB {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no PG DSN: %v", err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("PG unavailable: %v", err)
	}
	return d
}

// v8-H: 正常插入应生成连续链；篡改 tool_input 后校验必须报错。
func TestInterceptHashChainTamperDetection(t *testing.T) {
	d := testDBHash(t)
	const scope = "hash-chain-test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope)
	})
	ids := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		id, err := d.CreateDecidedIntercept(0, 0, scope, "test", "Bash",
			[]byte(`{"command":"echo ok"}`), "denied", "test reason")
		if err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	checked, broken, err := d.VerifyInterceptChain()
	if err != nil {
		t.Fatal(err)
	}
	if checked < 3 || len(broken) != 0 {
		t.Fatalf("clean chain: checked=%d broken=%v", checked, broken)
	}
	// Tamper with the middle row's immutable payload.
	if _, err := d.Exec(`UPDATE intercept_pending SET tool_input='{"command":"echo tampered"}' WHERE id=$1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	_, broken, err = d.VerifyInterceptChain()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range broken {
		if id == ids[1] {
			found = true
		}
	}
	if !found {
		t.Fatalf("tampered row %d not detected in broken=%v", ids[1], broken)
	}
}

// v8-H: row_hash 为空的 legacy 行必须被跳过，且不破坏后续链的连续性。
func TestInterceptHashChainSkipsLegacy(t *testing.T) {
	d := testDBHash(t)
	const scope = "hash-chain-legacy-test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope)
	})
	_, err := d.Exec(`INSERT INTO intercept_pending(task_id, tool_name, tool_input, status, reason, decision_source)
		VALUES ($1,'Bash','{}','denied','legacy','unknown')`, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateDecidedIntercept(0, 0, scope, "test", "Bash",
		[]byte(`{"command":"echo ok"}`), "denied", "fresh"); err != nil {
		t.Fatal(err)
	}
	checked, broken, err := d.VerifyInterceptChain()
	if err != nil {
		t.Fatal(err)
	}
	if checked < 1 || len(broken) != 0 {
		t.Fatalf("legacy skip: checked=%d broken=%v", checked, broken)
	}
}

// v8-H: 人工决策回填 human / 超时回填 timeout（不纳入哈希，正常决策不破坏链）。
func TestInterceptDecisionSourceBackfill(t *testing.T) {
	d := testDBHash(t)
	const scope = "source-backfill-test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope)
	})
	id, err := d.CreateInterceptPending(0, 0, scope, "test", "Bash",
		[]byte(`{"command":"echo ok"}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := d.ResolveIntercept(id, "allowed", "allow", "人工允许")
	if err != nil || !ok {
		t.Fatalf("resolve: ok=%v err=%v", ok, err)
	}
	var src string
	if err := d.QueryRow(`SELECT decision_source FROM intercept_pending WHERE id=$1`, id).Scan(&src); err != nil {
		t.Fatal(err)
	}
	if src != SourceHuman {
		t.Fatalf("human source = %q, want %q", src, SourceHuman)
	}
	checked, broken, err := d.VerifyInterceptChain()
	if err != nil {
		t.Fatal(err)
	}
	if len(broken) != 0 {
		t.Fatalf("decision broke chain: checked=%d broken=%v", checked, broken)
	}
}
