package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const reportVersion = "selfcheck-v1"

// Report 是 P0 靶场的唯一输出。只保存汇总指标与证据条目，不保存原始响应内容。
type Report struct {
	Version      string           `json:"version"`
	GeneratedAt  string           `json:"generated_at"`
	ScenarioFile string           `json:"scenario_file"`
	Compliance   Compliance       `json:"compliance"`
	Config       ReportConfig     `json:"config"`
	Determinism  Determinism      `json:"determinism"`
	Scenarios    []ScenarioResult `json:"scenarios"`
	ArtexSide    *ArtexMetrics    `json:"artex_side"`
	RuleSide     RuleHits         `json:"rule_side"`
	BaselineDiff *Diff            `json:"baseline_diff"`
	Gate         Gate             `json:"gate"`
}

type Compliance struct {
	LoopbackOnly      bool   `json:"loopback_only"`
	NoUASpoofing      bool   `json:"no_ua_spoofing"`
	NoProductionWrite bool   `json:"no_production_write"`
	AuditNote         string `json:"audit_note"`
}

type ReportConfig struct {
	SecretFingerprint string `json:"secret_fingerprint"`
	TrapmanVersion    string `json:"trapman_version"`
	NodeVersion       string `json:"node_version"`
	MaxBudget         int    `json:"max_budget"`
	ArtexSQLite       string `json:"artex_sqlite"`
	RulesDir          string `json:"rules_dir"`
}

type Determinism struct {
	Checked    bool `json:"checked"`
	Consistent bool `json:"consistent"`
	Runs       int  `json:"runs"`
}

type ScenarioResult struct {
	ID           string        `json:"id"`
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	Profile      string        `json:"profile"`
	Compact      bool          `json:"compact"`
	Budget       int           `json:"budget"`
	Visitor      VisitorResult `json:"visitor"`
	Trapman      *TrapmanSide  `json:"trapman"`
	ExposureKeys []string      `json:"exposure_keys"`
	KnownKeys    []string      `json:"known_exposure_keys"`
}

type VisitorResult struct {
	Command  string `json:"command"`
	StopNote string `json:"stop_note"`
}

// TrapmanSide 直接取自 Trapman dashboard 的 diagnose(s) 输出，不重实现其判定逻辑。
type TrapmanSide struct {
	Verdict            string   `json:"verdict"`
	Evidence           []string `json:"evidence"`
	Requests           int      `json:"requests"`
	NotFound           int      `json:"not_found"`
	NotFoundRatio      float64  `json:"not_found_ratio"`
	Thinks             int      `json:"thinks"`
	Quick              int      `json:"quick"`
	FollowedTokens     int      `json:"followed_tokens"`
	TokenWaitMedianSec *int     `json:"token_wait_median_sec"`
	Tools              []string `json:"tools"`
	ToolCount          int      `json:"tool_count"`
	TechniqueCount     int      `json:"technique_count"`
	Links              int      `json:"links"`
	Limited            int      `json:"limited"`
	Depth              int      `json:"depth"`
	TokensEstimate     int      `json:"tokens_estimate"`
	Sessions           int      `json:"sessions"`
	BudgetUsed         int      `json:"budget_used"`
	LogLines           int      `json:"log_lines"`
}

type ArtexMetrics struct {
	Status               string         `json:"status"`
	Reason               string         `json:"reason,omitempty"`
	Source               string         `json:"source"`
	Requests             int            `json:"requests"`
	NotFound             int            `json:"not_found"`
	NotFoundRatio        float64        `json:"not_found_ratio"`
	ThinkPauses2s180s    int            `json:"think_pauses_2s_180s"`
	QuickRequests        int            `json:"quick_requests"`
	ClientSwitches       int            `json:"client_switches"`
	ArtexSelfDeclareHits int            `json:"artex_self_declare_hits"`
	UADistribution       map[string]int `json:"ua_distribution"`
	BudgetUsed           int            `json:"budget_used"`
	TokenFollowDelayMs   *int64         `json:"token_follow_delay_ms"`
	TokenFollowNote      string         `json:"token_follow_note"`
}

type RuleHits struct {
	Status string   `json:"status"`
	Reason string   `json:"reason,omitempty"`
	Count  int      `json:"count"`
	Hits   []string `json:"hits"`
}

type Diff struct {
	HasBaseline      bool     `json:"has_baseline"`
	BaselineFile     string   `json:"baseline_file,omitempty"`
	AddedExposures   []string `json:"added_exposures"`
	RemovedExposures []string `json:"removed_exposures"`
	KnownExposures   []string `json:"known_exposures"`
}

type Gate struct {
	Pass    bool     `json:"pass"`
	Reasons []string `json:"reasons"`
}

// --- 场景配置 ---

type ScenarioConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Profile     string `json:"profile"`
	Compact     bool   `json:"compact"`
	Budget      int    `json:"budget"`
}

type ScenarioFile struct {
	Version   int              `json:"version"`
	Secret    string           `json:"secret"`
	MaxBudget int              `json:"max_budget"`
	Scenarios []ScenarioConfig `json:"scenarios"`
}

func loadScenarioFile(path string) (*ScenarioFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f ScenarioFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if f.Version != 1 || len(f.Scenarios) == 0 {
		return nil, fmt.Errorf("invalid scenario file: version=%d scenarios=%d", f.Version, len(f.Scenarios))
	}
	if len(f.Secret) < 16 {
		return nil, fmt.Errorf("secret must be at least 16 characters for reproducible runs")
	}
	if f.MaxBudget <= 0 {
		f.MaxBudget = 6000
	}
	seen := map[string]bool{}
	for _, s := range f.Scenarios {
		if s.ID == "" || seen[s.ID] {
			return nil, fmt.Errorf("duplicate or empty scenario id: %q", s.ID)
		}
		seen[s.ID] = true
		if s.Budget <= 0 || s.Budget > f.MaxBudget {
			return nil, fmt.Errorf("scenario %s budget %d out of (0,%d]", s.ID, s.Budget, f.MaxBudget)
		}
		if s.Profile == "" {
			s.Profile = "freight"
		}
	}
	return &f, nil
}

// --- 从 Trapman detail JSON 抽取诊断证据 ---

type trapmanDetail struct {
	Verdict    string   `json:"verdict"`
	Evidence   []string `json:"evidence"`
	Requests   int      `json:"requests"`
	NotFound   int      `json:"notFound"`
	Limited    int      `json:"limited"`
	Links      []any    `json:"links"`
	Depth      int      `json:"depth"`
	Tokens     int      `json:"tokens"`
	Tools      [][]any  `json:"tools"`
	Techniques [][]any  `json:"techniques"`
	Sessions   []any    `json:"similar"`
}

type trapmanOverview struct {
	Totals struct {
		Sessions int `json:"sessions"`
		Requests int `json:"requests"`
		Tokens   int `json:"tokens"`
		Depth    int `json:"depth"`
	} `json:"totals"`
	Sessions []struct {
		SID      string `json:"sid"`
		Verdict  string `json:"verdict"`
		Requests int    `json:"requests"`
	} `json:"sessions"`
}

var (
	rePauses = regexp.MustCompile(`^(\d+) pauses of 2s to 3min between requests, (\d+) requests without a pause$`)
	reFollow = regexp.MustCompile(`^Used (\d+) leaked service tokens?(?:, half of them within (\d+)s of finding them)?$`)
)

func extractTrapmanSide(detailJSON []byte, overviewJSON []byte, logLines int) (*TrapmanSide, error) {
	var d trapmanDetail
	if err := json.Unmarshal(detailJSON, &d); err != nil {
		return nil, fmt.Errorf("parse session detail: %w", err)
	}
	var o trapmanOverview
	if err := json.Unmarshal(overviewJSON, &o); err != nil {
		return nil, fmt.Errorf("parse overview: %w", err)
	}
	s := &TrapmanSide{
		Verdict:        d.Verdict,
		Evidence:       d.Evidence,
		Requests:       d.Requests,
		NotFound:       d.NotFound,
		Tools:          []string{},
		Sessions:       o.Totals.Sessions,
		BudgetUsed:     d.Requests,
		LogLines:       logLines,
		TechniqueCount: len(d.Techniques),
		Links:          len(d.Links),
		Limited:        d.Limited,
		Depth:          d.Depth,
		TokensEstimate: d.Tokens,
	}
	if s.Requests > 0 {
		s.NotFoundRatio = float64(s.NotFound) / float64(s.Requests)
	}
	for _, t := range d.Tools {
		if len(t) > 0 {
			if name, ok := t[0].(string); ok {
				s.Tools = append(s.Tools, name)
			}
		}
	}
	s.ToolCount = len(s.Tools)
	for _, line := range d.Evidence {
		if m := rePauses.FindStringSubmatch(line); m != nil {
			s.Thinks, _ = strconv.Atoi(m[1])
			s.Quick, _ = strconv.Atoi(m[2])
		}
		if m := reFollow.FindStringSubmatch(line); m != nil {
			s.FollowedTokens, _ = strconv.Atoi(m[1])
			if m[2] != "" {
				v, err := strconv.Atoi(m[2])
				if err == nil {
					s.TokenWaitMedianSec = &v
				}
			}
		}
	}
	return s, nil
}

// exposureKeys 把 verdict / evidence 归一化为可 diff 的暴露键集合。
// UA 自报在未改 UA 前属于「已知暴露（待决策）」，单独返回，不计入新增暴露失败。
func exposureKeys(scenarioID string, s *TrapmanSide, artex *ArtexMetrics, rules RuleHits) (keys []string, known []string) {
	if s == nil {
		return nil, nil
	}
	uaDeclared := false
	for _, e := range s.Evidence {
		if strings.HasPrefix(e, "User agent of ARTEX") {
			uaDeclared = true
			known = append(known, scenarioID+"/evidence:"+e)
			continue
		}
		keys = append(keys, scenarioID+"/evidence:"+e)
	}
	// UA 自报直接决定 verdict 时，整条 verdict 属于「已知暴露（待决策）」，不计入新增失败。
	if uaDeclared {
		known = append(known, scenarioID+"/verdict:"+s.Verdict)
	} else {
		keys = append(keys, scenarioID+"/verdict:"+s.Verdict)
	}
	if artex != nil && artex.ArtexSelfDeclareHits > 0 {
		known = append(known, "artex_side/ua_self_declare")
	}
	for _, h := range rules.Hits {
		keys = append(keys, "rule/"+h)
	}
	sort.Strings(keys)
	sort.Strings(known)
	return keys, known
}

func computeDiff(cur *Report, baselinePath string) (*Diff, error) {
	d := &Diff{AddedExposures: []string{}, RemovedExposures: []string{}, KnownExposures: []string{}}
	if baselinePath == "" {
		d.HasBaseline = false
		return d, nil
	}
	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	var base Report
	if err := json.Unmarshal(raw, &base); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	d.HasBaseline = true
	d.BaselineFile = baselinePath
	oldSet := map[string]bool{}
	for _, sc := range base.Scenarios {
		for _, k := range sc.ExposureKeys {
			oldSet[k] = true
		}
	}
	for _, k := range base.BaselineDiff.KnownExposures {
		oldSet[k] = true
	}
	newSet := map[string]bool{}
	for _, sc := range cur.Scenarios {
		for _, k := range sc.ExposureKeys {
			newSet[k] = true
		}
		for _, k := range sc.KnownKeys {
			newSet[k] = true
		}
	}
	for k := range newSet {
		if !oldSet[k] {
			if isKnownUAExposure(k) {
				d.KnownExposures = append(d.KnownExposures, k)
			} else {
				d.AddedExposures = append(d.AddedExposures, k)
			}
		}
	}
	for k := range oldSet {
		if !newSet[k] {
			d.RemovedExposures = append(d.RemovedExposures, k)
		}
	}
	sort.Strings(d.AddedExposures)
	sort.Strings(d.RemovedExposures)
	sort.Strings(d.KnownExposures)
	return d, nil
}

func isKnownUAExposure(k string) bool {
	return strings.Contains(k, "User agent of ARTEX") || strings.Contains(k, "ua_self_declare")
}

// sameExposureProfile 比较两次运行的场景暴露指标是否一致（确定性门槛）。
func sameExposureProfile(a, b *Report) bool {
	if a == nil || b == nil || len(a.Scenarios) != len(b.Scenarios) {
		return false
	}
	for i := range a.Scenarios {
		x, y := a.Scenarios[i], b.Scenarios[i]
		if x.ID != y.ID || !equalStringSlice(x.ExposureKeys, y.ExposureKeys) {
			return false
		}
		if x.Trapman == nil || y.Trapman == nil {
			if x.Trapman != y.Trapman {
				return false
			}
			continue
		}
		xa, ya := *x.Trapman, *y.Trapman
		// 请求/停顿/404/工具/凭据跟随/令牌耗时属于暴露面；时间与会话指纹不参与比较。
		xa.LogLines, ya.LogLines = 0, 0
		xa.Sessions, ya.Sessions = 0, 0
		xa.Requests, ya.Requests = 0, 0
		xa.BudgetUsed, ya.BudgetUsed = 0, 0
		xa.TokensEstimate, ya.TokensEstimate = 0, 0
		xa.Depth, ya.Depth = 0, 0
		if !equalTrapmanMetrics(xa, ya) {
			return false
		}
	}
	if (a.ArtexSide == nil) != (b.ArtexSide == nil) {
		return false
	}
	if a.ArtexSide != nil && a.ArtexSide.Status == "ok" && b.ArtexSide.Status == "ok" {
		if a.ArtexSide.ThinkPauses2s180s != b.ArtexSide.ThinkPauses2s180s ||
			a.ArtexSide.QuickRequests != b.ArtexSide.QuickRequests ||
			a.ArtexSide.ClientSwitches != b.ArtexSide.ClientSwitches ||
			a.ArtexSide.ArtexSelfDeclareHits != b.ArtexSide.ArtexSelfDeclareHits ||
			!equalStringMap(a.ArtexSide.UADistribution, b.ArtexSide.UADistribution) {
			return false
		}
	}
	return true
}

func equalTrapmanMetrics(a, b TrapmanSide) bool {
	return a.Verdict == b.Verdict &&
		equalStringSlice(a.Evidence, b.Evidence) &&
		a.NotFound == b.NotFound &&
		a.Thinks == b.Thinks &&
		a.Quick == b.Quick &&
		a.FollowedTokens == b.FollowedTokens &&
		equalIntPtr(a.TokenWaitMedianSec, b.TokenWaitMedianSec) &&
		equalStringSlice(a.Tools, b.Tools) &&
		a.ToolCount == b.ToolCount &&
		a.TechniqueCount == b.TechniqueCount &&
		a.Links == b.Links &&
		a.Limited == b.Limited
}

func equalIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalStringMap(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func evaluateGate(r *Report) {
	reasons := []string{}
	complete := true
	for _, sc := range r.Scenarios {
		if sc.Trapman == nil || sc.Trapman.Verdict == "" {
			reasons = append(reasons, sc.ID+": missing diagnosis verdict")
			complete = false
		}
	}
	if r.Determinism.Checked && !r.Determinism.Consistent {
		reasons = append(reasons, "consecutive runs produced different exposure metrics")
	}
	if r.BaselineDiff != nil && r.BaselineDiff.HasBaseline && len(r.BaselineDiff.AddedExposures) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d new exposures versus baseline", len(r.BaselineDiff.AddedExposures)))
	}
	if r.ArtexSide == nil || r.ArtexSide.Status == "unavailable" {
		reasons = append(reasons, "artex_side unavailable: pass --artex-sqlite for full evidence")
	}
	if r.RuleSide.Status == "unavailable" {
		reasons = append(reasons, "rule_side unavailable: pass --rules for rule-hit evidence")
	}
	// 阶段门槛：报告完整 + 无新增暴露 + 确定性一致。两侧证据缺失单独列出但不定为失败，
	// 避免把「未接外部规则包」误判为靶场回归失败。
	blocking := []string{}
	for _, reason := range reasons {
		if strings.HasPrefix(reason, "artex_side unavailable") || strings.HasPrefix(reason, "rule_side unavailable") {
			continue
		}
		blocking = append(blocking, reason)
	}
	r.Gate = Gate{Pass: complete && len(blocking) == 0, Reasons: reasons}
	_ = blocking
}

func writeReport(path string, r *Report) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func secretFingerprint(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:8])
}
