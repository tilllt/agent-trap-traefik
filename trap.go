// Package traefik is a Traefik middleware that hands probe traffic to an
// agent-trap engine and leaves the real application alone.
//
// It is a thin proxy, not a second trap: the engine stays the single source of
// truth for which paths are trapped. The middleware reads the engine's
// effective trap path regex from GET /api/trap-paths (so paths the engine's app
// probe removed are never matched here) and forwards matching requests to the
// engine's trap port. If the engine is unreachable, trap paths get a plain 502
// Bad Gateway; everything else passes through.
package traefik

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Config is the Traefik middleware configuration (dynamic configuration).
type Config struct {
	// EngineURL is the agent-trap trap port, e.g. http://agent-trap:8080.
	EngineURL string `json:"engineURL,omitempty"`
	// EngineAdminURL is the admin port, e.g. http://agent-trap:9090. When set,
	// the effective trap path regex is read from GET /api/trap-paths.
	EngineAdminURL string `json:"engineAdminURL,omitempty"`
	// EnginePathsToken is the bearer token for GET /api/trap-paths
	// (AGENT_TRAP_PATHS_TOKEN on the engine, or its admin/hub token).
	EnginePathsToken string `json:"enginePathsToken,omitempty"`
	// TrapRegex is the fallback regex used when no admin URL is configured or
	// the refresh fails. It is the regex from `agent-trap snippet traefik`.
	TrapRegex string `json:"trapRegex,omitempty"`
	// ExcludePaths always pass through: exact paths or "/prefix/*".
	ExcludePaths []string `json:"excludePaths,omitempty"`
	// MazeEntry is the engine path used when a held client asks for a non-trap
	// path. Defaults to the engine's admin mount (from /api/trap-paths) or /admin.
	MazeEntry string `json:"mazeEntry,omitempty"`
	// EngineTimeout bounds a single call to the engine. The engine delays trap
	// replies on purpose (1–4s by default, up to 24s), so the default is 40s.
	EngineTimeout string `json:"engineTimeout,omitempty"`
	// ConnectTimeout bounds establishing the TCP connection to the engine, so a
	// dead engine is detected quickly even while EngineTimeout is long. Default 2s.
	ConnectTimeout string `json:"connectTimeout,omitempty"`
	// PathsTimeout bounds the GET /api/trap-paths call on the admin port. The
	// admin API does not delay replies, so this stays short even though
	// EngineTimeout is long. Default 2s.
	PathsTimeout string `json:"pathsTimeout,omitempty"`
	// RefreshInterval is how often the effective trap regex is re-read. Default 5m.
	RefreshInterval string `json:"refreshInterval,omitempty"`
	// RetryInterval is how often the regex fetch is retried while no regex is
	// available yet (startup with the engine not up). Default 1s.
	RetryInterval string `json:"retryInterval,omitempty"`
	// DisableForwardedHeaders ignores X-Forwarded-For and uses the socket peer
	// as the client address. Default false (use the right-most XFF entry).
	DisableForwardedHeaders bool `json:"disableForwardedHeaders,omitempty"`
	// EscalateAfter enables client escalation: after this many distinct paths
	// answered 404 by the app within EscalateWindow, the client is held for
	// HoldFor. 0 disables escalation (default).
	EscalateAfter int `json:"escalateAfter,omitempty"`
	// EscalateWindow is the window for counting distinct 404 paths. Default 10m.
	EscalateWindow string `json:"escalateWindow,omitempty"`
	// HoldFor is how long an escalated client stays in the maze. Default 30m.
	HoldFor string `json:"holdFor,omitempty"`
	// ExemptCookies: requests carrying any of these app cookies are never
	// escalated (e.g. an authenticated session cookie).
	ExemptCookies []string `json:"exemptCookies,omitempty"`
	// Learn arms a trap path only after the application answers 404/410 for
	// that method and path LearnThreshold times; anything else marks it
	// app-owned. Default false.
	Learn bool `json:"learn,omitempty"`
	// LearnTTL bounds how long a learned path decision is kept. Default 24h.
	LearnTTL string `json:"learnTTL,omitempty"`
	// LearnThreshold is how many 404/410 responses a candidate path needs
	// before it is armed. Default 2; a single response is not enough.
	LearnThreshold int `json:"learnThreshold,omitempty"`

	// MaxSessions bounds the per-client state table. Default 10000.
	MaxSessions int `json:"maxSessions,omitempty"`
	// MaxInFlight bounds concurrent engine calls. Default 128.
	MaxInFlight int `json:"maxInFlight,omitempty"`
	// MaxRequestBody bounds a trap-path request body forwarded to the engine.
	// Default 1 MiB.
	MaxRequestBody int64 `json:"maxRequestBody,omitempty"`
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{}
}

type clientState struct {
	lastSeen  int64
	holdUntil int64
	misses    map[string]int64
}

type pathDecision uint8

const (
	pathUnknown pathDecision = iota
	pathOwned
	pathTrap
)

type learnEntry struct {
	decision pathDecision
	expires  int64
	misses   int
}

const maxLearnedPaths = 4096

type plugin struct {
	next         http.Handler
	engineURL    *url.URL
	adminURL     string
	pathsToken   string
	client       *http.Client
	timeout      time.Duration
	connect      time.Duration
	pathsTimeout time.Duration
	refresh      time.Duration
	retry        time.Duration

	fallbackRe  *regexp.Regexp
	excludes    []string
	mazeEntry   string
	mazePinned  bool
	noTrust     bool
	escalateCut int
	window      time.Duration
	hold        time.Duration
	exempt      map[string]bool
	maxSessions int
	maxBody     int64

	mu          sync.RWMutex
	effectiveRe *regexp.Regexp
	lastAttempt time.Time

	sem     chan struct{}
	stateMu sync.Mutex
	states  map[string]*clientState
	nowFunc func() time.Time

	learnOn        bool
	learnTTL       time.Duration
	learnThreshold int
	learnMu        sync.Mutex
	learned        map[string]learnEntry
}

// New creates the middleware.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config == nil {
		return nil, errors.New("agent-trap: empty configuration")
	}
	if next == nil {
		return nil, errors.New("agent-trap: next handler is nil")
	}

	p := &plugin{
		next:    next,
		states:  make(map[string]*clientState),
		nowFunc: func() time.Time { return time.Now() },
	}

	if config.EngineURL != "" {
		u, err := url.Parse(config.EngineURL)
		if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("agent-trap: engineURL must be an absolute http(s) URL: %q", config.EngineURL)
		}
		u.Path = strings.TrimRight(u.Path, "/")
		p.engineURL = u
	}
	if config.EngineAdminURL != "" {
		u, err := url.Parse(config.EngineAdminURL)
		if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("agent-trap: engineAdminURL must be an absolute http(s) URL: %q", config.EngineAdminURL)
		}
		p.adminURL = strings.TrimRight(config.EngineAdminURL, "/")
	}
	if p.engineURL == nil && p.adminURL == "" && config.TrapRegex == "" {
		return nil, errors.New("agent-trap: engineURL, engineAdminURL or trapRegex is required")
	}

	if config.TrapRegex != "" {
		re, err := regexp.Compile("(?i)" + config.TrapRegex)
		if err != nil {
			return nil, fmt.Errorf("agent-trap: trapRegex does not compile: %w", err)
		}
		p.fallbackRe = re
	}

	p.timeout = 40 * time.Second
	if config.EngineTimeout != "" {
		d, err := time.ParseDuration(config.EngineTimeout)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid engineTimeout %q", config.EngineTimeout)
		}
		p.timeout = d
	}
	p.connect = 2 * time.Second
	if config.ConnectTimeout != "" {
		d, err := time.ParseDuration(config.ConnectTimeout)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid connectTimeout %q", config.ConnectTimeout)
		}
		p.connect = d
	}
	p.pathsTimeout = 2 * time.Second
	if config.PathsTimeout != "" {
		d, err := time.ParseDuration(config.PathsTimeout)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid pathsTimeout %q", config.PathsTimeout)
		}
		p.pathsTimeout = d
	}
	p.learnOn = config.Learn
	p.learnTTL = 24 * time.Hour
	if config.LearnTTL != "" {
		d, err := time.ParseDuration(config.LearnTTL)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid learnTTL %q", config.LearnTTL)
		}
		p.learnTTL = d
	}
	if config.LearnThreshold < 0 {
		return nil, errors.New("agent-trap: learnThreshold must not be negative")
	}
	p.learnThreshold = 2
	if config.LearnThreshold > 0 {
		p.learnThreshold = config.LearnThreshold
	}
	if p.learnOn {
		p.learned = make(map[string]learnEntry)
	}
	p.refresh = 5 * time.Minute
	if config.RefreshInterval != "" {
		d, err := time.ParseDuration(config.RefreshInterval)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid refreshInterval %q", config.RefreshInterval)
		}
		p.refresh = d
	}
	p.retry = time.Second
	if config.RetryInterval != "" {
		d, err := time.ParseDuration(config.RetryInterval)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid retryInterval %q", config.RetryInterval)
		}
		p.retry = d
	}

	p.excludes = []string{"/.well-known/acme-challenge/*", "/healthz"}
	for _, e := range config.ExcludePaths {
		if e != "" {
			p.excludes = append(p.excludes, e)
		}
	}

	p.mazeEntry = "/admin"
	if config.MazeEntry != "" {
		p.mazeEntry = config.MazeEntry
		p.mazePinned = true
	}
	p.pathsToken = config.EnginePathsToken
	p.noTrust = config.DisableForwardedHeaders

	if config.EscalateAfter < 0 {
		return nil, errors.New("agent-trap: escalateAfter must not be negative")
	}
	p.escalateCut = config.EscalateAfter
	p.window = 10 * time.Minute
	if config.EscalateWindow != "" {
		d, err := time.ParseDuration(config.EscalateWindow)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid escalateWindow %q", config.EscalateWindow)
		}
		p.window = d
	}
	p.hold = 30 * time.Minute
	if config.HoldFor != "" {
		d, err := time.ParseDuration(config.HoldFor)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("agent-trap: invalid holdFor %q", config.HoldFor)
		}
		p.hold = d
	}
	p.exempt = make(map[string]bool, len(config.ExemptCookies))
	for _, c := range config.ExemptCookies {
		if c != "" {
			p.exempt[c] = true
		}
	}
	p.maxSessions = config.MaxSessions
	if p.maxSessions <= 0 {
		p.maxSessions = 10000
	}
	maxInFlight := config.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = 128
	}
	p.maxBody = config.MaxRequestBody
	if p.maxBody <= 0 {
		p.maxBody = 1 << 20
	}

	dialer := &net.Dialer{Timeout: p.connect, KeepAlive: 30 * time.Second}
	p.client = &http.Client{
		Timeout: p.timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   p.connect,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: p.timeout,
			DisableCompression:    true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	p.sem = make(chan struct{}, maxInFlight)
	if p.adminURL != "" {
		p.lastAttempt = p.nowFunc()
		p.fetchPaths(ctx)
	}
	return p, nil
}

// ServeHTTP implements the middleware.
func (p *plugin) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	p.ensureFresh()
	path := req.URL.Path

	if req.Method == http.MethodOptions || p.isExcluded(path) {
		p.next.ServeHTTP(rw, req)
		return
	}

	if p.learnOn {
		if re := p.currentRegex(); re != nil && re.MatchString(path) {
			if p.learnDecision(req.Method, path) != pathTrap {
				p.serveLearned(rw, req, path)
				return
			}
		}
	}

	// Held clients see the maze instead of the application. A trap path keeps
	// its own path; any other path is rewritten to the maze entry.
	if p.holdActive(req) && !isAssetPath(path) {
		re := p.currentRegex()
		if re != nil && re.MatchString(path) {
			p.handOver(rw, req, path, req.URL.RawPath)
			return
		}
		p.handOver(rw, req, p.mazePath(), "")
		return
	}

	if re := p.currentRegex(); re != nil && re.MatchString(path) {
		p.handOver(rw, req, path, req.URL.RawPath)
		return
	}

	if p.escalateCut > 0 && !p.exemptRequest(req) {
		sw := &statusWriter{ResponseWriter: rw}
		p.next.ServeHTTP(sw, req)
		if sw.status == http.StatusNotFound {
			p.recordMiss(req, path)
		}
		return
	}
	p.next.ServeHTTP(rw, req)
}

// ---------------------------------------------------------------------------
// effective trap paths

func (p *plugin) currentRegex() *regexp.Regexp {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.effectiveRe != nil {
		return p.effectiveRe
	}
	return p.fallbackRe
}

func (p *plugin) mazePath() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mazeEntry
}

// ensureFresh refreshes the effective regex when the interval has passed. No
// goroutines are started: the first request after the interval does the fetch,
// concurrent requests keep using the previous regex. While neither an
// effective regex nor a fallback exists (engine was down at startup), it
// retries at retryInterval instead of waiting a whole refresh interval.
func (p *plugin) ensureFresh() {
	if p.adminURL == "" {
		return
	}
	now := p.nowFunc()
	interval := p.refresh
	if !p.hasRegex() {
		interval = p.retry
	}
	p.mu.Lock()
	if !p.lastAttempt.IsZero() && now.Sub(p.lastAttempt) < interval {
		p.mu.Unlock()
		return
	}
	p.lastAttempt = now
	p.mu.Unlock()
	p.fetchPaths(context.Background())
}

func (p *plugin) hasRegex() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.effectiveRe != nil || p.fallbackRe != nil
}

func (p *plugin) fetchPaths(ctx context.Context) {
	reqCtx, cancel := context.WithTimeout(ctx, p.pathsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, p.adminURL+"/api/trap-paths", nil)
	if err != nil {
		return
	}
	if p.pathsToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.pathsToken)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return
	}
	var payload struct {
		Regex  string            `json:"regex"`
		Mounts map[string]string `json:"mounts"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err := dec.Decode(&payload); err != nil || payload.Regex == "" {
		return
	}
	re, err := regexp.Compile("(?i)" + payload.Regex)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.effectiveRe = re
	if !p.mazePinned && payload.Mounts != nil && payload.Mounts["admin"] != "" {
		p.mazeEntry = payload.Mounts["admin"]
	}
	p.mu.Unlock()
}

func (p *plugin) isExcluded(path string) bool {
	lp := strings.ToLower(path)
	for _, pat := range p.excludes {
		pat = strings.ToLower(pat)
		if strings.HasSuffix(pat, "/*") {
			base := strings.TrimSuffix(pat, "/*")
			if lp == base || strings.HasPrefix(lp, base+"/") {
				return true
			}
			continue
		}
		if lp == pat {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// engine handover

var hopByHop = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

// Client-supplied fingerprint headers the engine should not trust (same set the
// generated snippets drop).
var dropRequestHeaders = map[string]bool{
	"x-ja3":         true,
	"x-ja3-hash":    true,
	"x-ja4":         true,
	"x-tls-version": true,
	"x-tls-cipher":  true,
}

func (p *plugin) handOver(rw http.ResponseWriter, req *http.Request, path, rawPath string) {
	if p.engineURL == nil {
		writeBadGateway(rw)
		return
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-req.Context().Done():
		return
	default:
		// Engine call budget exhausted: fail safe for trap paths.
		writeBadGateway(rw)
		return
	}

	target := *p.engineURL
	target.Path = path
	target.RawPath = rawPath
	target.RawQuery = req.URL.RawQuery

	var body io.Reader = http.NoBody
	if req.Body != nil {
		body = io.LimitReader(req.Body, p.maxBody)
	}
	out, err := http.NewRequestWithContext(req.Context(), req.Method, target.String(), body)
	if err != nil {
		writeBadGateway(rw)
		return
	}
	out.Host = req.Host
	out.Header = make(http.Header, len(req.Header))
	connectionListed := map[string]bool{}
	for _, v := range req.Header.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			f = strings.ToLower(strings.TrimSpace(f))
			if f != "" {
				connectionListed[f] = true
			}
		}
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "host" || hopByHop[lk] || connectionListed[lk] || dropRequestHeaders[lk] {
			continue
		}
		for _, v := range vals {
			out.Header.Add(k, v)
		}
	}
	p.setForwardingHeaders(out, req)

	resp, err := p.client.Do(out)
	if err != nil {
		writeBadGateway(rw)
		return
	}
	defer resp.Body.Close()

	dst := rw.Header()
	connectionListed = map[string]bool{}
	for _, v := range resp.Header.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			f = strings.ToLower(strings.TrimSpace(f))
			if f != "" {
				connectionListed[f] = true
			}
		}
	}
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHop[lk] || connectionListed[lk] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	if dst.Get("X-Robots-Tag") == "" {
		dst.Set("X-Robots-Tag", "noindex, nofollow")
	}
	rw.WriteHeader(resp.StatusCode)
	io.Copy(rw, resp.Body)
}

func (p *plugin) setForwardingHeaders(out, in *http.Request) {
	client := clientIP(in, p.noTrust)
	if p.noTrust {
		out.Header.Set("X-Forwarded-For", client)
	} else {
		xff := in.Header.Get("X-Forwarded-For")
		if xff == "" {
			out.Header.Set("X-Forwarded-For", client)
		} else {
			out.Header.Set("X-Forwarded-For", xff)
		}
	}
	if out.Header.Get("X-Forwarded-Host") == "" && in.Host != "" {
		out.Header.Set("X-Forwarded-Host", in.Host)
	}
	if out.Header.Get("X-Forwarded-Proto") == "" {
		if in.TLS != nil {
			out.Header.Set("X-Forwarded-Proto", "https")
		} else {
			out.Header.Set("X-Forwarded-Proto", "http")
		}
	}
}

// ---------------------------------------------------------------------------
// escalation state

func clientIP(req *http.Request, noTrust bool) string {
	if !noTrust {
		if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			last := strings.TrimSpace(parts[len(parts)-1])
			if last != "" {
				return last
			}
		}
		if real := strings.TrimSpace(req.Header.Get("X-Real-IP")); real != "" {
			return real
		}
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err == nil {
		return host
	}
	return req.RemoteAddr
}

func clientKey(req *http.Request, noTrust bool) string {
	h := fnv.New64a()
	h.Write([]byte(req.UserAgent()))
	return clientIP(req, noTrust) + "|" + fmt.Sprintf("%x", h.Sum64())
}

func (p *plugin) exemptRequest(req *http.Request) bool {
	if len(p.exempt) == 0 {
		return false
	}
	for _, c := range req.Cookies() {
		if p.exempt[c.Name] {
			return true
		}
	}
	return false
}

func (p *plugin) holdActive(req *http.Request) bool {
	if p.escalateCut <= 0 {
		return false
	}
	key := clientKey(req, p.noTrust)
	now := p.nowFunc().UnixNano()
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	st := p.states[key]
	if st == nil {
		return false
	}
	if st.holdUntil > now {
		st.lastSeen = now
		return true
	}
	if st.holdUntil != 0 {
		st.holdUntil = 0
	}
	return false
}

func (p *plugin) recordMiss(req *http.Request, path string) {
	if p.escalateCut <= 0 {
		return
	}
	key := clientKey(req, p.noTrust)
	now := p.nowFunc().UnixNano()
	cutoff := now - int64(p.window)
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	st := p.states[key]
	if st == nil {
		if len(p.states) >= p.maxSessions {
			p.evictOldestLocked()
		}
		st = &clientState{misses: make(map[string]int64)}
		p.states[key] = st
	}
	st.lastSeen = now
	if st.misses == nil {
		st.misses = make(map[string]int64)
	}
	for k, seen := range st.misses {
		if seen < cutoff {
			delete(st.misses, k)
		}
	}
	if _, ok := st.misses[path]; !ok {
		st.misses[path] = now
	}
	if len(st.misses) >= p.escalateCut {
		st.holdUntil = now + int64(p.hold)
		st.misses = make(map[string]int64)
	}
}

// evictOldestLocked drops the least recently seen client. Called only when the
// table is full, so the O(n) scan is bounded by maxSessions and rare.
func (p *plugin) evictOldestLocked() {
	var oldestKey string
	var oldest int64
	for k, st := range p.states {
		if oldestKey == "" || st.lastSeen < oldest {
			oldestKey = k
			oldest = st.lastSeen
		}
	}
	if oldestKey != "" {
		delete(p.states, oldestKey)
	}
}

func isAssetPath(path string) bool {
	lp := strings.ToLower(path)
	dot := strings.LastIndexByte(lp, '.')
	if dot < 0 {
		return false
	}
	switch lp[dot:] {
	case ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// response writer wrapper for 404 observation

// statusWriter records the status code while keeping streaming and upgrade
// capabilities available to the next handler.
// serveLearned passes a trap-candidate request to the application during
// learning and records whether the path is app-owned or missing.
func (p *plugin) serveLearned(rw http.ResponseWriter, req *http.Request, path string) {
	sw := &statusWriter{ResponseWriter: rw}
	p.next.ServeHTTP(sw, req)
	status := sw.status
	if status == 0 {
		status = http.StatusOK
	}
	p.recordLearn(req.Method, path, status)
}

func learnKey(method, path string) string {
	return method + "\x00" + path
}

func (p *plugin) learnDecision(method, path string) pathDecision {
	key := learnKey(method, path)
	now := p.nowFunc().UnixNano()
	p.learnMu.Lock()
	defer p.learnMu.Unlock()
	e, ok := p.learned[key]
	if !ok {
		return pathUnknown
	}
	if e.expires <= now {
		delete(p.learned, key)
		return pathUnknown
	}
	return e.decision
}

func (p *plugin) recordLearn(method, path string, status int) {
	decision := pathOwned
	if status == http.StatusNotFound || status == http.StatusGone {
		decision = pathTrap
	}
	key := learnKey(method, path)
	now := p.nowFunc().UnixNano()
	p.learnMu.Lock()
	defer p.learnMu.Unlock()
	if decision == pathTrap && p.learnThreshold > 1 {
		misses := 1
		if prev, ok := p.learned[key]; ok && prev.expires > now && prev.decision == pathUnknown {
			misses = prev.misses + 1
		}
		if misses < p.learnThreshold {
			p.storeLearnedLocked(key, now, learnEntry{
				decision: pathUnknown,
				expires:  now + int64(p.learnTTL),
				misses:   misses,
			})
			return
		}
	}
	p.storeLearnedLocked(key, now, learnEntry{
		decision: decision,
		expires:  now + int64(p.learnTTL),
	})
}

func (p *plugin) storeLearnedLocked(key string, now int64, entry learnEntry) {
	if _, exists := p.learned[key]; !exists && len(p.learned) >= maxLearnedPaths {
		for k, v := range p.learned {
			if v.expires <= now {
				delete(p.learned, k)
			}
		}
		if len(p.learned) >= maxLearnedPaths {
			for k := range p.learned {
				delete(p.learned, k)
				break
			}
		}
	}
	p.learned[key] = entry
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("agent-trap: underlying response writer cannot hijack")
}

func (w *statusWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// ---------------------------------------------------------------------------
// engine-unavailable fallback

// writeBadGateway answers a trap path when the engine cannot. It is deliberately
// a plain 502: no fabricated credentials or files that would give the trap away.
func writeBadGateway(rw http.ResponseWriter) {
	http.Error(rw, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
}
