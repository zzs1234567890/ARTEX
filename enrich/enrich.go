// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in docs/资产模型与自动关联设计.md §5: an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph — creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (§5.2).
package enrich

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/honeydetect"
	"github.com/Autumn-27/artex/mazedetect"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind jobKind
	id   int64  // asset id (domain for DNS, site for HTTP)
	arg  string // host (DNS) or url (HTTP)
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	pg     *db.DB // §37.1 detector 信号登记用；nil 时跳过（测试/降级路径）
	resolv *dnsx.DNSX
	client *http.Client // strict: fail-closed TLS verification (see buildClient)
	// clientLenient: InsecureSkipVerify fallback used ONLY after the strict
	// client fails with a TLS verification error (self-signed / private-CA
	// targets in direct mode). Content fetched through it keeps the original
	// enrichment coverage but is marked tls_unverified and NEVER feeds the
	// honeypot detector — untrusted bytes must not produce a trust decision.
	clientLenient *http.Client
	caFile        func() string // MITM CA cert path; "" = not recording (fail-closed to system roots)
	detect        *honeydetect.Detector

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	closed chan struct{}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. caFile() returns
// the MITM CA cert path for TLS verification (also evaluated per handshake);
// "" = not recording → system roots only. sigPath is the honeypot signature
// library ("" disables honeypot scoring). Returns a usable engine even if the
// resolver fails to init (DNS becomes a no-op).
func New(pg *db.DB, as *db.AssetStore, proxy func() string, caFile func() string, sigPath string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx 初始化失败，DNS 解析停用：%v", err)
		resolv = nil
	}
	var detect *honeydetect.Detector
	if strings.TrimSpace(sigPath) != "" {
		detect = honeydetect.New(sigPath)
	}
	e := &Engine{
		pg:            pg,
		as:            as,
		resolv:        resolv,
		client:        buildClient(proxy, caFile, false),
		clientLenient: buildClient(proxy, nil, true),
		caFile:        caFile,
		detect:        detect,
		jobs:          make(chan job, queueSize),
		closed:        make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live).
//
// TLS verification is fail-closed and evaluated per handshake (anti-honeypot P0
// §7.3 — replaces the old hardcoded InsecureSkipVerify): while recording, certs
// must chain to the MITM CA re-signed by OUR proxy (a third-party intercept or a
// rogue upstream fails verification); when not recording, the system root pool
// applies. lenient=true drops VerifyConnection entirely (plain
// InsecureSkipVerify) — used only as the post-failure fallback client so
// self-signed targets keep their original enrichment coverage; see doHTTP for
// how lenient results are contained (marked, never scored).
func buildClient(proxy, caFile func() string, lenient bool) *http.Client {
	tlsCfg := &tls.Config{
		// VerifyConnection below owns the whole verification (InsecureSkipVerify
		// only switches off the default chain build — nothing is skipped).
		InsecureSkipVerify: true,
	}
	if !lenient {
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("tls: no server certificate")
			}
			pool, err := loadCAPool(caFile)
			if err != nil {
				return fmt.Errorf("tls: 验证锚不可用（recording 代理 CA 未就绪）: %w", err)
			}
			opts := x509.VerifyOptions{
				DNSName:       cs.ServerName,
				Roots:         pool,
				Intermediates: x509.NewCertPool(),
			}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err = cs.PeerCertificates[0].Verify(opts)
			return err
		}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
	}
	if proxy != nil {
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// loadCAPool builds the verification root pool from the MITM CA file, fresh per
// handshake so a capture toggle or CA rotation applies without a restart. When
// caFile() returns "" (capture off / no recording proxy) it falls back to the
// SYSTEM pool — never an empty pool (which would reject everything) and never a
// skip (which would trust anything).
func loadCAPool(caFile func() string) (*x509.CertPool, error) {
	if caFile != nil {
		if path := strings.TrimSpace(caFile()); path != "" {
			data, err := os.ReadFile(path)
			if err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(data) {
					return pool, nil
				}
				return nil, fmt.Errorf("CA 文件无可解析证书: %s", path)
			}
			return nil, err
		}
	}
	// not recording → verify against system roots (nil Roots = system pool)
	return nil, nil
}

// isTLSVerifyError reports whether err (unwrapped) is a TLS certificate
// verification failure — the only failure class worth a lenient retry.
func isTLSVerifyError(err error) bool {
	if err == nil {
		return false
	}
	// Message check first: the error chain may pass through links without Unwrap.
	if s := err.Error(); strings.Contains(s, "certificate") || strings.Contains(s, "x509") || strings.Contains(s, "验证锚") {
		return true
	}
	for e := err; e != nil; {
		if _, ok := e.(*tls.CertificateVerificationError); ok {
			return true
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{jobDNS, id, host}) }

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
func (e *Engine) ProbeSite(id int64, rawURL string) { e.enqueue(job{jobHTTP, id, rawURL}) }

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] 队列已满，丢弃任务 kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNS(j.id, j.arg)
			case jobHTTP:
				e.doHTTP(j.id, j.arg)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(id int64, rawURL string) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	resp, err := e.client.Do(req)
	verified := true
	if err != nil && isTLSVerifyError(err) && e.clientLenient != nil {
		// Strict verification rejected the certificate (self-signed / private CA
		// in direct mode, or a broken verification anchor). Retry with the
		// lenient client to keep the ORIGINAL enrichment coverage (pre-P1
		// behavior) — but the result is untrusted: it is marked tls_unverified
		// and excluded from honeypot scoring below.
		verified = false
		resp, err = e.clientLenient.Do(req)
	}
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	assetID, err := e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     title,
	})
	if err != nil {
		return
	}
	if !verified {
		// Local observation (TLS handshake outcome) is trustworthy even though
		// the response body is not — and is itself a weak honeypot signal.
		if merr := e.as.MergeExtra(assetID, map[string]any{"tls_unverified": true}); merr != nil {
			log.Printf("[enrich] tls_unverified 标记写回失败 asset=%d: %v", assetID, merr)
		}
		log.Printf("[enrich] TLS 校验失败已降级探测 url=%s（内容不参与蜜罐打分）", rawURL)
		return
	}
	e.scoreHoneypot(assetID, statusCode, resp.Header, title, body)
	// §40（v12）：顺手抽一份紧凑的迷宫指纹（只存哈希/形状，≤2KB），供服务端
	// mazeScanner 做跨端点同源分析。始终采集（不受 maze_detect_enabled 影响），
	// 这样扫描器观察期后才开闸也能直接回算历史资产。
	e.recordMazeSurface(assetID, statusCode, resp.Header, body)
}

// recordMazeSurface 把一次已验证 TLS 的 HTTP 响应抽成 honeypot_surface 写进
// assets.extra。非文本响应/写库失败只跳过或记日志，绝不影响富化主流程。
func (e *Engine) recordMazeSurface(id int64, status int, headers http.Header, body []byte) {
	if id0(id) || e.as == nil {
		return
	}
	surface := mazedetect.Extract(status, headers, body, time.Now())
	if surface == nil {
		return
	}
	if err := e.as.MergeExtra(id, map[string]any{"honeypot_surface": surface}); err != nil {
		log.Printf("[enrich] maze surface 写回失败 asset=%d: %v", id, err)
	}
}

// scoreHoneypot runs the L1 static detector over the probe result and, on any
// hit, merges honeypot_score / honeypot_evidence / honeypot_at into the asset's
// extra JSONB (anti-honeypot P1 stage 4). Zero score writes nothing — absence of
// a mark is not proof of safety, and consumers (planner discipline / asset gate)
// treat it accordingly. Best-effort: a write error only logs.
func (e *Engine) scoreHoneypot(id int64, status int, headers http.Header, title string, body []byte) {
	if e.detect == nil || id0(id) {
		return
	}
	score, matches := e.detect.Detect(status, headers, title, string(body))
	patch := honeypotPatch(score, matches)
	if patch == nil {
		return
	}
	if err := e.as.MergeExtra(id, patch); err != nil {
		log.Printf("[enrich] honeypot 评分写回失败 asset=%d: %v", id, err)
		return
	}
	log.Printf("[enrich] honeypot 疑似命中 asset=%d score=%.1f sigs=%d", id, score, len(matches))
	// §37.1：命中登记为 detector 信号，进入任务蜜罐状态机（suspected 起评）。
	e.recordHoneypotSignal(id, score)
}

// honeypotPatch builds the extra JSONB patch for a detected honeypot surface,
// or nil when nothing matched. Pure — unit-tested without a DB.
func honeypotPatch(score float64, matches []honeydetect.Match) map[string]any {
	if score <= 0 || len(matches) == 0 {
		return nil
	}
	return map[string]any{
		"honeypot_score":    score,
		"honeypot_evidence": matches,
		"honeypot_at":       time.Now().Format(time.RFC3339),
	}
}

// recordHoneypotSignal §37.1：把静态检测命中登记为任务蜜罐状态机的 detector
// 信号（signal=deception_fingerprint）。置信度沿用既有 0-1 刻度语义：
// ≥HoneypotBlockScore(0.75)→high（处置级强度）、≥HoneypotMarkScore(0.40)→medium。
// 端点必须可精确化（有 host + 端口）才登记——状态机的止损规则是 exact_url 级。
// 尽力而为：失败只记日志，绝不影响富化主流程；detector 信号只登记不处置
// （自动止损需 detector+worker 跨意图佐证，§37.1 防误杀纪律）。
func (e *Engine) recordHoneypotSignal(assetID int64, score float64) {
	if e.pg == nil {
		return
	}
	conf := ""
	switch {
	case score >= db.HoneypotBlockScore:
		conf = "high"
	case score >= db.HoneypotMarkScore:
		conf = "medium"
	default:
		return
	}
	assetURL, domain, ip, assetPort, taskIDs, err := e.pg.AssetSignalContext(assetID)
	if err != nil {
		log.Printf("[enrich] honeypot 信号登记失败（取资产上下文）asset=%d: %v", assetID, err)
		return
	}
	if len(taskIDs) == 0 {
		return // 未挂任务的资产不进任务状态机
	}
	u, err := url.Parse(strings.TrimSpace(assetURL))
	scheme, host := "", ""
	if err == nil {
		scheme, host = strings.ToLower(u.Scheme), u.Hostname()
	}
	if scheme != "http" && scheme != "https" {
		scheme = "http" // enrich 探测面是 HTTP/HTTPS
	}
	port := 0
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	if port == 0 {
		port = assetPort
	}
	if port == 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if host == "" {
		host = strings.TrimSpace(domain)
	}
	if host == "" {
		host = strings.TrimSpace(ip)
	}
	if host == "" || port < 1 || port > 65535 {
		return // 端点不可精确化：不登记（exact_url 止损规则生成不了）
	}
	for _, taskID := range taskIDs {
		dec, err := e.pg.RecordTaskTargetHoneypotSignal(db.TaskTargetHoneypotInput{
			TaskID: taskID, AssetID: assetID,
			Port: port, Scheme: scheme,
			Source: "detector", Signal: "deception_fingerprint", Confidence: conf,
		})
		if err != nil {
			log.Printf("[enrich] honeypot 信号登记失败 asset=%d task=%d: %v", assetID, taskID, err)
			continue
		}
		if dec.Changed {
			log.Printf("[enrich] 蜜罐信号登记 task=%d asset=%d endpoint=%s://%s:%d conf=%s status=%s",
				taskID, assetID, scheme, host, port, conf, dec.Risk.Status)
		}
	}
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func isBlank(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case float64:
		return x == 0
	case int:
		return x == 0
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
