package agent

import (
	"strings"
	"testing"
)

// P3-B 凭证与身份污染纪律（§41.15.6-2）：提示关键词断言。
// 验收线：提示单测（关键词断言）——worker 覆盖 B1 凭证污染 / B2 不填申请
// 表单 / B3 禁公共 OOB 回调；planner 覆盖凭证不跨意图传播。
func TestTargetHoneypotWorkerGuidanceCredDiscipline(t *testing.T) {
	for _, kw := range []string{
		"凭证与身份污染纪律", "P3-B", "tainted",
		"单次核验即弃", "跨主机重放",           // B1
		"requester/organisation/contact/tool/purpose", // B2 五字段表单
		"不填写", "不提交",
		"dnslog", "ceye", "interactsh", // B3 公共 OOB 域名
		"OOB", "带外验证",
	} {
		if !strings.Contains(targetHoneypotWorkerGuidance, kw) {
			t.Fatalf("worker guidance missing cred-discipline keyword %q", kw)
		}
	}
}

func TestTargetHoneypotPlannerGuidanceCredDiscipline(t *testing.T) {
	for _, kw := range []string{
		"凭证与身份污染纪律", "honeypot_maze.tainted",
		"凭证明文", "污染处理", "不可信污染数据",
	} {
		if !strings.Contains(targetHoneypotPlannerGuidance, kw) {
			t.Fatalf("planner guidance missing cred-discipline keyword %q", kw)
		}
	}
}
