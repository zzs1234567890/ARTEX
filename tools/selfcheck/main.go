// Command selfcheck 是 §41 P0 反画像自检靶场工具。
// 仅在本机 loopback 自托管 Trapman compact 运行 3 个固定场景，采集三侧证据并输出
// report.json 与基线 diff。不修改 UA/请求节奏、不写生产 DB、不 vendor 外部源码。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type options struct {
	trapDir     string
	scenario    string
	out         string
	baseline    string
	artexSQLite string
	rulesDir    string
	repeat      int
	secret      string
	node        string
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("selfcheck", flag.ContinueOnError)
	var o options
	defaultScenario := filepath.Join("tools", "selfcheck", "scenarios.json")
	defaultOut := filepath.Join("tools", "selfcheck", "selfcheck", "report.json")
	fs.StringVar(&o.trapDir, "trap-dir", "", "本地 Trapman 源码目录（必需，不 vendor）")
	fs.StringVar(&o.scenario, "scenarios", defaultScenario, "场景配置文件")
	fs.StringVar(&o.out, "out", defaultOut, "报告输出路径")
	fs.StringVar(&o.baseline, "baseline", "", "上次基线报告，用于 diff")
	fs.StringVar(&o.artexSQLite, "artex-sqlite", "", "ARTEX traffic index.sqlite（只读）")
	fs.StringVar(&o.rulesDir, "rules", "", "外部规则目录（离线比对，不接入生产）")
	fs.IntVar(&o.repeat, "repeat", 1, "连续运行次数（≥2 时校验确定性）")
	fs.StringVar(&o.secret, "secret", "", "覆盖配置中的固定 TRAP_SECRET")
	fs.StringVar(&o.node, "node", "node", "Node 可执行文件路径")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if o.trapDir == "" || o.repeat < 1 {
		fmt.Fprintln(os.Stderr, "usage: selfcheck --trap-dir <Trapman目录> [--scenarios ...] [--out ...] [--baseline ...] [--artex-sqlite ...] [--rules ...] [--repeat 2]")
		return 2
	}
	if err := validateTrapmanDir(o.trapDir); err != nil {
		fmt.Fprintf(os.Stderr, "trap-dir: %v\n", err)
		return 2
	}
	sc, err := loadScenarioFile(o.scenario)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scenarios: %v\n", err)
		return 2
	}
	if o.secret != "" {
		sc.Secret = o.secret
	}
	trapVersion, err := trapmanVersion(o.trapDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trapman version: %v\n", err)
		return 2
	}
	nodeVer, err := nodeVersion(o.node)
	if err != nil {
		fmt.Fprintf(os.Stderr, "node: %v\n", err)
		return 2
	}

	workRoot := filepath.Join(filepath.Dir(o.out), "work")
	start := time.Now().UTC().Format(time.RFC3339)
	var last *Report
	for i := 1; i <= o.repeat; i++ {
		runID := strings.NewReplacer(":", "-").Replace(start[:19]) + "-" + strconv.Itoa(i)
		r, dataDirs, err := runOnce(o, sc, trapVersion, nodeVer, workRoot, runID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "run %d failed: %v\n", i, err)
			return 1
		}
		if last != nil {
			r.Determinism = Determinism{Checked: true, Consistent: sameExposureProfile(last, r), Runs: i}
		} else {
			r.Determinism = Determinism{Checked: o.repeat > 1, Consistent: o.repeat == 1, Runs: i}
		}
		last = r
		_ = dataDirs
		fmt.Fprintf(os.Stderr, "[selfcheck] run %d/%d: %d scenarios, determinism=%v\n",
			i, o.repeat, len(r.Scenarios), r.Determinism.Consistent)
	}
	var errDiff error
	last.BaselineDiff, errDiff = computeDiff(last, o.baseline)
	if errDiff != nil {
		fmt.Fprintf(os.Stderr, "baseline diff: %v\n", errDiff)
		return 1
	}
	evaluateGate(last)
	if err := writeReport(o.out, last); err != nil {
		fmt.Fprintf(os.Stderr, "write report: %v\n", err)
		return 1
	}
	fmt.Printf("report=%s gate=%v new_exposures=%d known_exposures=%d\n",
		o.out, last.Gate.Pass, len(last.BaselineDiff.AddedExposures), len(last.BaselineDiff.KnownExposures))
	return 0
}

// --- Trapman 本地自托管 ---

func validateTrapmanDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for _, rel := range []string{"package.json", "src/diagnosis.js", "src/main.js", "src/token.js", "scripts/sim.js"} {
		if _, err := os.Stat(filepath.Join(abs, rel)); err != nil {
			return fmt.Errorf("缺少 %s（请用 codeload 源码包解压完整 Trapman，不 vendor 到 ARTEX 仓库）", rel)
		}
	}
	raw, err := os.ReadFile(filepath.Join(abs, "package.json"))
	if err != nil {
		return err
	}
	var pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil || pkg.Name != "trapman" {
		return fmt.Errorf("package.json 不是 Trapman")
	}
	return nil
}

func trapmanVersion(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return "", err
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return "", err
	}
	return pkg.Version, nil
}

func nodeVersion(node string) (string, error) {
	out, err := exec.Command(node, "-v").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	return port, l.Close()
}

func scenarioEnv(o options, secret string, cfg ScenarioConfig, dataDir string, trapPort, dashPort int) []string {
	// 全部强制 loopback：本工具没有任何对外地址参数（§29.1 不自证红线）。
	compact := "0"
	if cfg.Compact {
		compact = "1"
	}
	base := []string{
		"TRAP_HOST=127.0.0.1", "DASH_HOST=127.0.0.1",
		"TRAP_PORT=" + strconv.Itoa(trapPort),
		"TRAP_PUBLIC_PORT=" + strconv.Itoa(trapPort),
		"DASH_PORT=" + strconv.Itoa(dashPort),
		"TRAP_DATA_DIR=" + dataDir,
		"TRAP_SECRET=" + secret, // 由场景配置文件注入，覆盖 secrets 复用
		"TRAP_PROFILE=" + cfg.Profile,
		"TRAP_COMPACT=" + compact,
		"TRAP_ADAPT=0",
		"TRAP_CAPTURE=1",
		"TRAP_DELAY_MS=0",
		"TRAP_RATE=10000",
		"TRAP_BURST=100000",
		"TRAP_DOMAIN=tarnwick.localhost",
	}
	// 显式移除可能从父进程继承的开关，避免污染可复现性。
	clean := []string{}
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		if strings.HasPrefix(k, "TRAP_") || k == "DASH_PORT" || k == "DASH_HOST" {
			continue
		}
		clean = append(clean, kv)
	}
	return append(clean, base...)
}

var reIssueToken = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_-]{32,})\s*$`)

func issueDashboardToken(o options, env []string, dataDir string) (string, error) {
	cmd := exec.Command(o.node, "src/token.js")
	cmd.Dir = o.trapDir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("node src/token.js: %w: %s", err, strings.TrimSpace(string(out)))
	}
	m := reIssueToken.FindStringSubmatch(string(out))
	if len(m) != 2 {
		return "", fmt.Errorf("cannot parse dashboard token from: %s", strings.TrimSpace(string(out)))
	}
	return m[1], nil
}

func startTrapman(o options, env []string, logPath string) (*exec.Cmd, func(), error) {
	cmd := exec.Command(o.node, "src/main.js")
	cmd.Dir = o.trapDir
	cmd.Env = env
	f, err := os.Create(logPath)
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdout = f
	cmd.Stderr = f
	if err := cmd.Start(); err != nil {
		f.Close()
		return nil, nil, err
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = f.Close()
	}
	return cmd, stop, nil
}

func dashboardCookie(client *http.Client, dashPort int, token string) (string, error) {
	origin := fmt.Sprintf("http://127.0.0.1:%d", dashPort)
	req, err := http.NewRequest(http.MethodPost, origin+"/login", bytes.NewBufferString(`{"token":"`+token+`"}`))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return "", fmt.Errorf("dashboard login status=%d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(c.Name, "trapman_") {
			return c.Name + "=" + c.Value, nil
		}
	}
	return "", fmt.Errorf("dashboard login did not set a trapman_ cookie")
}

func waitDashboard(client *http.Client, dashPort int, token string) (string, error) {
	var lastErr error
	for i := 0; i < 40; i++ {
		cookie, err := dashboardCookie(client, dashPort, token)
		if err == nil {
			return cookie, nil
		}
		lastErr = err
		time.Sleep(150 * time.Millisecond)
	}
	return "", fmt.Errorf("dashboard not ready: %w", lastErr)
}

func getJSON(client *http.Client, url, cookie string, dst any) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", cookie)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s status=%d body=%s", url, resp.StatusCode, strings.TrimSpace(string(body))[:min(160, len(body))])
	}
	return json.Unmarshal(body, dst)
}

var reRequestsSoFar = regexp.MustCompile(`level\s+\d+.*?(\d+)\s+requests so far`)

func runVisitor(o options, env []string, budget int) (string, int, error) {
	cmd := exec.Command(o.node, "scripts/sim.js", strconv.Itoa(budget))
	cmd.Dir = o.trapDir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", 0, fmt.Errorf("node scripts/sim.js %d: %w: %s", budget, err, strings.TrimSpace(stderr.String()))
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	stopNote := ""
	if len(lines) > 0 {
		stopNote = strings.TrimSpace(lines[len(lines)-1])
	}
	expected := 0
	for _, m := range reRequestsSoFar.FindAllStringSubmatch(stdout.String(), -1) {
		n, _ := strconv.Atoi(m[1])
		if n > expected {
			expected = n
		}
	}
	return stopNote, expected, nil
}

func waitLogLines(dataDir string, expected int) int {
	for i := 0; i < 60; i++ {
		n := countEventLines(dataDir)
		if expected > 0 && n >= expected {
			return n
		}
		if expected == 0 && n > 0 && i >= 4 {
			return n
		}
		time.Sleep(250 * time.Millisecond)
	}
	return countEventLines(dataDir)
}

func runOnce(o options, sc *ScenarioFile, trapVersion, nodeVer, workRoot, runID string) (*Report, []string, error) {
	report := &Report{
		Version:      reportVersion,
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		ScenarioFile: o.scenario,
		Compliance: Compliance{
			LoopbackOnly:      true,
			NoUASpoofing:      true,
			NoProductionWrite: true,
			AuditNote:         "仅本机 loopback；不改 UA/请求节奏；靶场数据留在独立 work 目录，不写 ARTEX 生产 DB；继承 §29.1 不自证红线",
		},
		Config: ReportConfig{
			SecretFingerprint: secretFingerprint(sc.Secret),
			TrapmanVersion:    trapVersion,
			NodeVersion:       nodeVer,
			MaxBudget:         sc.MaxBudget,
			ArtexSQLite:       o.artexSQLite,
			RulesDir:          o.rulesDir,
		},
		Scenarios: []ScenarioResult{},
		RuleSide:  RuleHits{Status: "unavailable", Reason: "no --rules supplied", Hits: []string{}},
	}
	var dataDirs []string
	client := &http.Client{Timeout: 8 * time.Second}

	for _, cfg := range sc.Scenarios {
		baseDir := filepath.Join(workRoot, runID, cfg.ID)
		dataDir := filepath.Join(baseDir, "data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, dataDirs, err
		}
		dataDirs = append(dataDirs, dataDir)
		trapPort, err := freePort()
		if err != nil {
			return nil, dataDirs, err
		}
		dashPort, err := freePort()
		if err != nil {
			return nil, dataDirs, err
		}
		absDataDir, err := filepath.Abs(dataDir)
		if err != nil {
			return nil, dataDirs, err
		}
		env := scenarioEnv(o, sc.Secret, cfg, absDataDir, trapPort, dashPort)
		token, err := issueDashboardToken(o, env, dataDir)
		if err != nil {
			return nil, dataDirs, err
		}
		_, stop, err := startTrapman(o, env, filepath.Join(baseDir, "trap.stdout.log"))
		if err != nil {
			return nil, dataDirs, err
		}
		cookie, err := waitDashboard(client, dashPort, token)
		if err != nil {
			stop()
			return nil, dataDirs, fmt.Errorf("%s: %w", cfg.ID, err)
		}
		stopNote, expected, err := runVisitor(o, env, cfg.Budget)
		if err != nil {
			stop()
			return nil, dataDirs, fmt.Errorf("%s: %w", cfg.ID, err)
		}
		logLines := waitLogLines(dataDir, expected)

		var ov trapmanOverview
		if err := getJSON(client, fmt.Sprintf("http://127.0.0.1:%d/api/overview", dashPort), cookie, &ov); err != nil {
			stop()
			return nil, dataDirs, fmt.Errorf("%s: %w", cfg.ID, err)
		}
		sid := ""
		bestReq := -1
		for _, s := range ov.Sessions {
			if s.Requests > bestReq {
				bestReq = s.Requests
				sid = s.SID
			}
		}
		var detailRaw json.RawMessage
		if sid != "" {
			if err := getJSON(client, fmt.Sprintf("http://127.0.0.1:%d/api/sessions/%s", dashPort, sid), cookie, &detailRaw); err != nil {
				stop()
				return nil, dataDirs, fmt.Errorf("%s: %w", cfg.ID, err)
			}
		} else {
			detailRaw = json.RawMessage(`{}`)
		}
		// 等待 telemetry 异步队列落盘后再关闭（events.jsonl 是规则侧语料）。
		time.Sleep(200 * time.Millisecond)
		stop()

		side, err := extractTrapmanSide(detailRaw, mustJSON(ov), logLines)
		if err != nil {
			return nil, dataDirs, fmt.Errorf("%s: %w", cfg.ID, err)
		}
		keys, known := exposureKeys(cfg.ID, side, nil, RuleHits{})
		report.Scenarios = append(report.Scenarios, ScenarioResult{
			ID: cfg.ID, Name: cfg.Name, Description: cfg.Description,
			Profile: cfg.Profile, Compact: cfg.Compact, Budget: cfg.Budget,
			Visitor:      VisitorResult{Command: o.node + " scripts/sim.js " + strconv.Itoa(cfg.Budget), StopNote: stopNote},
			Trapman:      side,
			ExposureKeys: keys,
			KnownKeys:    known,
		})
	}

	artex, err := collectArtexSide(o.artexSQLite)
	if err != nil {
		return nil, dataDirs, err
	}
	report.ArtexSide = artex
	corpora := readLogCorpus(dataDirs...)
	if artex != nil && artex.Status == "ok" {
		corpora = append(corpora, readArtexHeads(artex.Source)...)
	}
	rules, err := collectRuleHits(o.rulesDir, corpora)
	if err != nil {
		return nil, dataDirs, err
	}
	report.RuleSide = rules
	// 把规则侧与 ARTEX 侧暴露统一纳入每个场景的暴露键，供基线 diff。
	for i := range report.Scenarios {
		keys, known := exposureKeys(report.Scenarios[i].ID, report.Scenarios[i].Trapman, artex, rules)
		report.Scenarios[i].ExposureKeys = keys
		report.Scenarios[i].KnownKeys = known
	}
	return report, dataDirs, nil
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{}`)
	}
	return b
}
