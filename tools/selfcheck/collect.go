package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

const (
	thinkMinSec = 2
	thinkMaxSec = 180
)

// classifyClient 对齐 Trapman diagnosis.js 的 TOOLS 粗粒度分类，用于统计客户端切换数。
var clientPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ARTEX (declared)", regexp.MustCompile(`(?i)artex`)},
	{"ARTEX (norma client)", regexp.MustCompile(`^norma/`)},
	{"trapman-sim", regexp.MustCompile(`(?i)trapman-sim`)},
	{"sqlmap", regexp.MustCompile(`(?i)sqlmap`)},
	{"nuclei", regexp.MustCompile(`(?i)nuclei`)},
	{"curl", regexp.MustCompile(`(?i)^curl/`)},
	{"wget", regexp.MustCompile(`(?i)^wget/`)},
	{"python", regexp.MustCompile(`(?i)python|aiohttp|httpx`)},
	{"go", regexp.MustCompile(`(?i)go-http-client`)},
	{"node", regexp.MustCompile(`(?i)^node|undici|axios`)},
	{"browser", regexp.MustCompile(`(?i)^mozilla|headlesschrome|playwright|puppeteer`)},
}

func classifyClient(ua string) string {
	for _, p := range clientPatterns {
		if p.re.MatchString(ua) {
			return p.name
		}
	}
	if ua == "" {
		return "no user agent"
	}
	return "other"
}

var reUAHeader = regexp.MustCompile(`(?im)^user-agent:\s*(.+?)\s*$`)

// collectArtexSide 只读扫描 ARTEX traffic sqlite 的既有请求日志，不做任何新请求。
// token_follow_delay_ms 无法仅凭单向请求日志可靠还原，固定留空并附说明（事实边界）。
func collectArtexSide(sqlitePath string) (*ArtexMetrics, error) {
	m := &ArtexMetrics{
		Status:          "unavailable",
		Source:          "",
		UADistribution:  map[string]int{},
		TokenFollowNote: "需结合靶场侧 evidence（Used N leaked service tokens / half of them within Xs）；ARTEX 请求日志无凭证泄露归属，不做推断",
	}
	if sqlitePath == "" {
		m.Reason = "no --artex-sqlite supplied"
		return m, nil
	}
	abs, err := filepath.Abs(sqlitePath)
	if err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(abs) + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open artex sqlite: %w", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT e.ts, e.status, b.req_head
		FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id
		WHERE e.ts IS NOT NULL ORDER BY e.ts`)
	if err != nil {
		return nil, fmt.Errorf("query exchanges: %w", err)
	}
	defer rows.Close()

	var lastTS int64
	var clients []string
	for rows.Next() {
		var ts int64
		var status sql.NullInt64
		var head sql.NullString
		if err := rows.Scan(&ts, &status, &head); err != nil {
			return nil, err
		}
		m.Requests++
		if status.Valid && status.Int64 == 404 {
			m.NotFound++
		}
		ua := ""
		if head.Valid {
			if mm := reUAHeader.FindStringSubmatch(head.String); len(mm) == 2 {
				ua = strings.TrimSpace(mm[1])
			}
		}
		client := classifyClient(ua)
		clients = append(clients, client)
		m.UADistribution[ua]++
		if strings.Contains(strings.ToLower(ua), "artex") || strings.HasPrefix(ua, "norma/") {
			m.ArtexSelfDeclareHits++
		}
		if lastTS > 0 {
			gap := ts - lastTS // traffic.exchanges.ts 是 Unix 秒
			if gap >= thinkMinSec && gap <= thinkMaxSec {
				m.ThinkPauses2s180s++
			} else if gap >= 0 && gap < thinkMinSec {
				m.QuickRequests++
			}
		}
		lastTS = ts
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if m.Requests > 0 {
		m.NotFoundRatio = float64(m.NotFound) / float64(m.Requests)
	}
	prev := ""
	for _, c := range clients {
		if c != prev {
			m.ClientSwitches++
			prev = c
		}
	}
	if m.ClientSwitches > 0 {
		m.ClientSwitches-- // 首次出现不算切换
	}
	m.BudgetUsed = m.Requests
	m.Status = "ok"
	m.Source = abs
	return m, nil
}

// --- 规则侧离线比对（可插拔，不 vendor 外部规则，不接入生产闸口） ---

type ruleIndicator struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Regex   bool   `json:"regex"`
}

type ruleDocument struct {
	Indicators []ruleIndicator `json:"indicators"`
}

var reQuoted = regexp.MustCompile(`"([^"\\]{8,200})"`)

// collectRuleHits 对本地捕获文本做离线匹配。
//   - *.json：明确的 {id, pattern, regex?} 清单（数组或 {"indicators":[...]}）；
//   - 其他文本（Sigma/Suricata/YARA 等）：逐行提取 ≥8 字符的引号串做字面包含匹配，
//     命中记 <文件名>:<行号>，便于回溯原规则；不做完整规则语法解析。
func collectRuleHits(rulesDir string, corpora []string) (RuleHits, error) {
	out := RuleHits{Status: "unavailable", Reason: "no --rules supplied", Hits: []string{}}
	if rulesDir == "" {
		return out, nil
	}
	var paths []string
	err := filepath.WalkDir(rulesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if len(paths) == 0 {
		out.Reason = "rules directory is empty"
		return out, nil
	}
	corpus := strings.ToLower(strings.Join(corpora, "\n"))
	hits := map[string]bool{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 10*1024*1024 {
			continue
		}
		if strings.EqualFold(filepath.Ext(path), ".json") {
			var list []ruleIndicator
			if err := json.Unmarshal(raw, &list); err != nil {
				var doc ruleDocument
				if err2 := json.Unmarshal(raw, &doc); err2 != nil {
					return out, fmt.Errorf("parse rule json %s: %w", path, err)
				}
				list = doc.Indicators
			}
			for _, ind := range list {
				if ind.ID == "" || ind.Pattern == "" {
					continue
				}
				matched := false
				if ind.Regex {
					re, err := regexp.Compile(ind.Pattern)
					if err == nil {
						matched = re.MatchString(corpus)
					}
				} else {
					matched = strings.Contains(corpus, strings.ToLower(ind.Pattern))
				}
				if matched {
					hits[ind.ID] = true
				}
			}
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			for _, m := range reQuoted.FindAllStringSubmatch(line, -1) {
				needle := strings.ToLower(m[1])
				if len(strings.TrimSpace(needle)) < 8 {
					continue
				}
				if strings.Contains(corpus, needle) {
					hits[filepath.Base(path)+":"+strconv.Itoa(lineNo)] = true
					break
				}
			}
		}
	}
	out.Status = "ok"
	out.Reason = ""
	for h := range hits {
		out.Hits = append(out.Hits, h)
	}
	sort.Strings(out.Hits)
	if len(out.Hits) > 100 {
		out.Hits = out.Hits[:100]
	}
	out.Count = len(out.Hits)
	return out, nil
}

// readArtexHeads 读取 ARTEX 请求头样本（上限 1000 条）供规则侧离线匹配，不做任何新请求。
func readArtexHeads(path string) []string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(abs)+"?mode=ro")
	if err != nil {
		return nil
	}
	defer db.Close()
	rows, err := db.Query(`SELECT b.req_head FROM exchange_bodies b
		WHERE b.req_head <> '' LIMIT 1000`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var head string
		if err := rows.Scan(&head); err == nil {
			out = append(out, head)
		}
	}
	return out
}

// readLogCorpus 读取本机 Trapman 捕获日志（仅 events/capture 摘要，不含响应体）。
func readLogCorpus(dataDirs ...string) []string {
	var out []string
	for _, dir := range dataDirs {
		if dir == "" {
			continue
		}
		for _, rel := range []string{"events.jsonl"} {
			if raw, err := os.ReadFile(filepath.Join(dir, rel)); err == nil && len(raw) < 8*1024*1024 {
				out = append(out, string(raw))
			}
		}
		_ = filepath.WalkDir(filepath.Join(dir, "capture"), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
				return nil
			}
			if raw, err := os.ReadFile(path); err == nil && len(raw) < 8*1024*1024 {
				out = append(out, string(raw))
			}
			return nil
		})
	}
	return out
}

func countEventLines(dataDir string) int {
	raw, err := os.ReadFile(filepath.Join(dataDir, "events.jsonl"))
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "{") {
			n++
		}
	}
	return n
}
