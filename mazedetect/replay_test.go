package mazedetect

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// TestCorpusReplayNoFindings 是 §40.10-C 的真实语料回放验收（默认跳过）：
//
//	MAZE_REPLAY_SQLITE=data/traffic/_index/index.sqlite go test ./mazedetect -run TestCorpusReplayNoFindings -v
//
// 把现网 86 台真实主机的响应按主机聚合抽成 Surface，作为"一个任务"跑
// Analyze：允许 0 个端点达到 MarkScore（任何命中都说明权重/排除字典需要
// 按实证再收紧）。
func TestCorpusReplayNoFindings(t *testing.T) {
	path := os.Getenv("MAZE_REPLAY_SQLITE")
	if path == "" {
		t.Skip("MAZE_REPLAY_SQLITE not set")
	}
	// Copy the index to a temp dir first (real corpus is live; never touch it).
	tmp, err := os.MkdirTemp("", "maze-replay-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	src, err := os.Open(path)
	if err != nil {
		t.Fatalf("open corpus: %v", err)
	}
	dstPath := filepath.Join(tmp, "index.sqlite")
	dst, err := os.Create(dstPath)
	if err != nil {
		src.Close()
		t.Fatalf("create copy: %v", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		src.Close()
		dst.Close()
		t.Fatalf("copy corpus: %v", err)
	}
	src.Close()
	dst.Close()
	db, err := sql.Open("sqlite", dstPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`
		SELECT e.host, e.status, COALESCE(e.content_type,''), COALESCE(e.url_template,''), COALESCE(b.resp_head,''), b.resp_body
		FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
		ORDER BY e.host, e.id`)
	if err != nil {
		t.Fatalf("query exchanges: %v", err)
	}
	defer rows.Close()

	type probe struct {
		host    string
		status  int
		headers http.Header
		title   string
		body    []byte
	}
	byHost := map[string][]probe{}
	var allExchanges []TrafficExchange
	for rows.Next() {
		var host, ct, path, respHead string
		var status int
		var body []byte
		if err := rows.Scan(&host, &status, &ct, &path, &respHead, &body); err != nil {
			t.Fatalf("scan: %v", err)
		}
		st, h, err := parseRawResponse(respHead)
		if err != nil || st == 0 {
			st = status
		}
		if h.Get("Content-Type") == "" && ct != "" {
			h.Set("Content-Type", ct)
		}
		byHost[host] = append(byHost[host], probe{host: host, status: st, headers: h, title: extractPageTitle(body), body: body})
		allExchanges = append(allExchanges, TrafficExchange{
			Host: host, Path: cleanTrafficPath(path), Method: "GET", Status: st, RespBody: body,
		})
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(byHost) == 0 {
		t.Fatal("corpus is empty")
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	strategies := map[string][]Endpoint{}
	now := time.Unix(1796100000, 0)
	for _, host := range hosts {
		ps := byHost[host]
		// 策略 A：该主机第一条可抽取的文本响应（近似 enrich 单次根路径探测）。
		var first *Surface
		var firstTitle string
		// 策略 B：该主机正文最长的一条可抽取文本响应。
		var longest *Surface
		var longestTitle string
		longestLen := -1
		for _, p := range ps {
			s := Extract(p.status, p.headers, p.body, now)
			if s == nil {
				continue
			}
			if first == nil {
				// 仅取"像根页面"的响应：纯静态资源跳过（text/css、js 等），
				// 优先 HTML/JSON/纯文本。
				ct := mainContentType(p.headers.Get("Content-Type"))
				if isHTMLCT(ct) || isJSONCT(ct) || ct == "text/plain" || ct == "" {
					first, firstTitle = s, p.title
				}
			}
			if len(p.body) > longestLen {
				longestLen = len(p.body)
				longest, longestTitle = s, p.title
			}
		}
		if first != nil {
			strategies["first"] = append(strategies["first"], Endpoint{
				AssetID: int64(len(strategies["first"]) + 1), URL: "http://" + host, Host: host,
				Port: 443, Scheme: "https", Title: firstTitle, Surface: first,
			})
		}
		if longest != nil {
			strategies["longest"] = append(strategies["longest"], Endpoint{
				AssetID: int64(len(strategies["longest"]) + 1), URL: "http://" + host, Host: host,
				Port: 443, Scheme: "https", Title: longestTitle, Surface: longest,
			})
		}
	}
	// §41.6 C: replay with maze_traffic_evidence enabled as well (passive only).
	allowed := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		allowed[h] = true
	}
	trafficEv := ExtractTrafficEvidence(allExchanges, allowed)

	for name, eps := range strategies {
		for _, mode := range []string{"plain", "traffic_evidence"} {
			input := eps
			if mode == "traffic_evidence" {
				input = make([]Endpoint, len(eps))
				copy(input, eps)
				for i := range input {
					cp := *input[i].Surface
					if bucket, ok := trafficEv.HostN404[input[i].Host]; ok {
						cp.N404 = bucket
					}
					cp.Hit = trafficEv.Hit
					input[i].Surface = &cp
				}
			}
			findings := Analyze(input, now)
			t.Logf("strategy=%s mode=%s hosts=%d endpoints=%d findings=%d", name, mode, len(hosts), len(input), len(findings))
			for _, f := range findings {
				var host, title string
				for _, e := range input {
					if e.AssetID == f.AssetID {
						host, title = e.Host, e.Title
					}
				}
				t.Errorf("FALSE POSITIVE strategy=%s mode=%s host=%s title=%q score=%.2f conf=%s families=%v peers=%d digest=%s",
					name, mode, host, title, f.Score, f.Confidence, f.Families, f.Peers, f.Digest)
			}
		}
	}
}

var rawStatusRe = regexp.MustCompile(`^HTTP/\S+\s+(\d{3})`)

// parseRawResponse parses a recorded raw response head (status line + headers).
func parseRawResponse(head string) (int, http.Header, error) {
	h := http.Header{}
	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	status := 0
	if len(lines) > 0 {
		if m := rawStatusRe.FindStringSubmatch(strings.TrimSpace(lines[0])); m != nil {
			status, _ = strconv.Atoi(m[1])
		}
	}
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:i])
		v := strings.TrimSpace(line[i+1:])
		h.Add(k, v)
	}
	return status, h, nil
}

var pageTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractPageTitle(body []byte) string {
	m := pageTitleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(string(m[1]))
}
