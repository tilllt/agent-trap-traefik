package crowdsecbridge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type fakeLAPI struct {
	mu           sync.Mutex
	logins       int
	tokensIssued int
	alertCalls   int
	alerts       []alertPayload
	alertAuths   []string
	loginStatus  int
	alertStatus  int
	rejectFirst  bool
	startAlert   chan struct{}
	releaseAlert chan struct{}
}

func (f *fakeLAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/watchers/login", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.logins++
		status := f.loginStatus
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		var req loginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.MachineID == "" || req.Password == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.tokensIssued++
		tok := fmt.Sprintf("tok-%d", f.tokensIssued)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":   200,
			"expire": "2099-01-01T00:00:00Z",
			"token":  tok,
		})
	})
	mux.HandleFunc("/v1/alerts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.alertCalls++
		call := f.alertCalls
		status := f.alertStatus
		rejectFirst := f.rejectFirst
		started := f.startAlert
		release := f.releaseAlert
		f.mu.Unlock()
		if started != nil {
			select {
			case started <- struct{}{}:
			default:
			}
		}
		if release != nil {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		f.mu.Lock()
		f.alertAuths = append(f.alertAuths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		if (rejectFirst && call == 1) || status == 0 && r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		var payload []alertPayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.alerts = append(f.alerts, payload...)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `["1"]`)
	})
	return mux
}

func (f *fakeLAPI) setAlertStatus(code int) {
	f.mu.Lock()
	f.alertStatus = code
	f.mu.Unlock()
}

func (f *fakeLAPI) snapshot() (logins, alertCalls int, alerts []alertPayload, auths []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, f.alertCalls, append([]alertPayload(nil), f.alerts...), append([]string(nil), f.alertAuths...)
}

const testWebhookSecret = "test-webhook-secret"

func newTestBridge(t *testing.T, f *fakeLAPI, mutate func(*Config)) *Bridge {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	cfg := Config{
		ListenAddr:       "127.0.0.1:0",
		LAPIURL:          srv.URL,
		MachineID:        "agent-trap",
		Password:         "pw",
		WebhookSecret:    testWebhookSecret,
		Categories:       []string{"ai-agent"},
		MinConfidence:    "medium",
		DecisionType:     "ban",
		DecisionDuration: "4h",
		DedupeWindow:     5 * time.Minute,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func classifiedEvent(ip, category, confidence, tool string) map[string]any {
	return map[string]any{
		"type":      "alert",
		"ip":        ip,
		"category":  category,
		"sessionId": "sess-1",
		"host":      "app.example",
		"alert":     map[string]any{"rule": "classified", "message": "Session classified as AI agent"},
		"data": map[string]any{
			"category":       category,
			"confidence":     confidence,
			"tool":           tool,
			"classification": "llm-agent",
		},
	}
}

func postEvent(t *testing.T, h http.Handler, ev any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	sendHeaders := make(map[string]string, len(headers)+2)
	for k, v := range headers {
		sendHeaders[k] = v
	}
	if _, set := sendHeaders["X-Agent-Trap-Signature"]; !set {
		ts := time.Now().Unix()
		sendHeaders["X-Agent-Trap-Timestamp"] = fmt.Sprint(ts)
		sendHeaders["X-Agent-Trap-Signature"] = sign(testWebhookSecret, ts, body)
	}
	req := httptest.NewRequest(http.MethodPost, "http://bridge.test/hook", bytes.NewReader(body))
	for k, v := range sendHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func sign(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

func TestAIClassifiedAlertCreatesDecision(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, nil)
	rec := postEvent(t, b.Handler(), classifiedEvent("203.0.113.9", "ai-agent", "high", "ChatGPT agent"), nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	logins, alertCalls, alerts, auths := f.snapshot()
	if logins != 1 || alertCalls != 1 || len(alerts) != 1 {
		t.Fatalf("logins=%d alertCalls=%d alerts=%d", logins, alertCalls, len(alerts))
	}
	if auths[0] != "Bearer tok-1" {
		t.Fatalf("authorization = %q", auths[0])
	}
	a := alerts[0]
	if len(a.Decisions) != 1 {
		t.Fatalf("decisions = %d", len(a.Decisions))
	}
	d := a.Decisions[0]
	if d.Duration != "4h" || d.Scope != "Ip" || d.Value != "203.0.113.9" ||
		d.Type != "ban" || d.Scenario != "agent-trap/ai-agent" || d.Origin != "agent-trap" {
		t.Fatalf("decision = %+v", d)
	}
	if a.Scenario != d.Scenario || a.Kind != "agent-trap" || !a.Remediation {
		t.Fatalf("alert = %+v", a)
	}
	if a.Source.Value != "203.0.113.9" || a.Source.Scope != "Ip" {
		t.Fatalf("source = %+v", a.Source)
	}
	if a.Message == "" || !containsAll(a.Message, "AI agent", "ChatGPT agent", "high confidence", "app.example") {
		t.Fatalf("message = %q", a.Message)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		found := false
		for i := 0; i+len(p) <= len(s); i++ {
			if s[i:i+len(p)] == p {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func TestIgnoresNonMatchingEvents(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, nil)
	cases := map[string]map[string]any{
		"not alert": {"type": "request", "ip": "203.0.113.9", "category": "ai-agent"},
		"other rule": {
			"type": "alert", "ip": "203.0.113.9", "category": "ai-agent",
			"alert": map[string]any{"rule": "first-touch"},
		},
		"scanner category": classifiedEvent("203.0.113.9", "scanner", "high", "nuclei"),
		"low confidence":   classifiedEvent("203.0.113.9", "ai-agent", "low", ""),
		"invalid ip":       classifiedEvent("not-an-ip", "ai-agent", "high", ""),
		"private ip":       classifiedEvent("10.1.2.3", "ai-agent", "high", ""),
		"loopback ip":      classifiedEvent("127.0.0.1", "ai-agent", "high", ""),
		"ipv6 loopback":    classifiedEvent("::1", "ai-agent", "high", ""),
	}
	for name, ev := range cases {
		rec := postEvent(t, b.Handler(), ev, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d body=%s", name, rec.Code, rec.Body.String())
		}
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["accepted"] != false {
			t.Errorf("%s: accepted = %v", name, resp["accepted"])
		}
	}
	if _, _, alerts, _ := f.snapshot(); len(alerts) != 0 {
		t.Fatalf("unexpected decisions: %d", len(alerts))
	}

	t.Run("scanner category can be enabled", func(t *testing.T) {
		f2 := &fakeLAPI{}
		b2 := newTestBridge(t, f2, func(c *Config) { c.Categories = []string{"ai-agent", "scanner"} })
		rec := postEvent(t, b2.Handler(), classifiedEvent("203.0.113.10", "scanner", "high", "nuclei"), nil)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
		_, _, alerts, _ := f2.snapshot()
		if len(alerts) != 1 || alerts[0].Decisions[0].Scenario != "agent-trap/scanner" {
			t.Fatalf("alerts = %+v", alerts)
		}
	})

	t.Run("private ips can be allowed", func(t *testing.T) {
		f3 := &fakeLAPI{}
		b3 := newTestBridge(t, f3, func(c *Config) { c.AllowPrivateIPs = true })
		rec := postEvent(t, b3.Handler(), classifiedEvent("10.1.2.3", "ai-agent", "high", ""), nil)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
		_, _, alerts, _ := f3.snapshot()
		if len(alerts) != 1 || alerts[0].Decisions[0].Value != "10.1.2.3" {
			t.Fatalf("alerts = %+v", alerts)
		}
	})
}

func TestWebhookSignature(t *testing.T) {
	const secret = "s3cr3t-webhook"
	f := &fakeLAPI{}
	b := newTestBridge(t, f, func(c *Config) { c.WebhookSecret = secret })
	ev := classifiedEvent("203.0.113.11", "ai-agent", "high", "")
	body, _ := json.Marshal(ev)
	now := time.Now().Unix()

	if rec := postEvent(t, b.Handler(), ev, map[string]string{"X-Agent-Trap-Signature": ""}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d", rec.Code)
	}
	if rec := postEvent(t, b.Handler(), ev, map[string]string{
		"X-Agent-Trap-Timestamp": fmt.Sprint(now),
		"X-Agent-Trap-Signature": "v1=deadbeef",
	}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d", rec.Code)
	}
	stale := now - 600
	if rec := postEvent(t, b.Handler(), ev, map[string]string{
		"X-Agent-Trap-Timestamp": fmt.Sprint(stale),
		"X-Agent-Trap-Signature": sign(secret, stale, body),
	}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale status = %d", rec.Code)
	}
	if rec := postEvent(t, b.Handler(), ev, map[string]string{
		"X-Agent-Trap-Timestamp": fmt.Sprint(now),
		"X-Agent-Trap-Signature": sign(secret, now, body),
	}); rec.Code != http.StatusAccepted {
		t.Fatalf("valid signature status = %d body=%s", rec.Code, rec.Body.String())
	}
	if _, _, alerts, _ := f.snapshot(); len(alerts) != 1 {
		t.Fatalf("alerts = %d", len(alerts))
	}
}

func TestDedupeWindow(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, func(c *Config) { c.DedupeWindow = 10 * time.Second })
	clock := time.Now()
	b.now = func() time.Time { return clock }
	b.lapi.now = b.now

	ev := classifiedEvent("203.0.113.12", "ai-agent", "high", "")
	if rec := postEvent(t, b.Handler(), ev, nil); rec.Code != http.StatusAccepted {
		t.Fatalf("first status = %d", rec.Code)
	}
	rec := postEvent(t, b.Handler(), ev, nil)
	if rec.Code != http.StatusOK || !containsAll(rec.Body.String(), "deduplicated") {
		t.Fatalf("second status = %d body=%s", rec.Code, rec.Body.String())
	}
	clock = clock.Add(8 * time.Second)
	if rec := postEvent(t, b.Handler(), ev, nil); rec.Code != http.StatusOK {
		t.Fatalf("inside window status = %d body=%s", rec.Code, rec.Body.String())
	}
	// Another IP is not blocked by the first IP's window.
	if rec := postEvent(t, b.Handler(), classifiedEvent("203.0.113.13", "ai-agent", "high", ""), nil); rec.Code != http.StatusAccepted {
		t.Fatalf("different ip status = %d", rec.Code)
	}
	clock = clock.Add(3 * time.Second)
	if rec := postEvent(t, b.Handler(), ev, nil); rec.Code != http.StatusAccepted {
		t.Fatalf("after window status = %d body=%s", rec.Code, rec.Body.String())
	}
	_, _, alerts, _ := f.snapshot()
	if len(alerts) != 3 {
		t.Fatalf("alerts = %d, want 3", len(alerts))
	}
}

func TestRetriesAfter401WithFreshLogin(t *testing.T) {
	f := &fakeLAPI{rejectFirst: true}
	b := newTestBridge(t, f, nil)
	rec := postEvent(t, b.Handler(), classifiedEvent("203.0.113.14", "ai-agent", "high", ""), nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	logins, alertCalls, alerts, auths := f.snapshot()
	if logins != 2 || alertCalls != 2 || len(alerts) != 1 {
		t.Fatalf("logins=%d alertCalls=%d alerts=%d", logins, alertCalls, len(alerts))
	}
	if len(auths) != 2 || auths[0] != "Bearer tok-1" || auths[1] != "Bearer tok-2" {
		t.Fatalf("auths = %v", auths)
	}
}

func TestFailedDecisionReleasesDedupe(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, nil)
	ev := classifiedEvent("203.0.113.15", "ai-agent", "high", "")
	f.setAlertStatus(http.StatusInternalServerError)
	rec := postEvent(t, b.Handler(), ev, nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("failed status = %d body=%s", rec.Code, rec.Body.String())
	}
	f.setAlertStatus(0)
	rec = postEvent(t, b.Handler(), ev, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("retry status = %d body=%s", rec.Code, rec.Body.String())
	}
	if _, _, alerts, _ := f.snapshot(); len(alerts) != 1 {
		t.Fatalf("alerts = %d", len(alerts))
	}
}

func TestWebhookSecretRequiredUnlessDryRun(t *testing.T) {
	cfg := Config{
		ListenAddr:       "127.0.0.1:0",
		LAPIURL:          "http://127.0.0.1:1",
		MachineID:        "agent-trap",
		Password:         "pw",
		Categories:       []string{"ai-agent"},
		MinConfidence:    "medium",
		DecisionType:     "ban",
		DecisionDuration: "4h",
		DedupeWindow:     5 * time.Minute,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("configuration without webhook secret accepted outside dry-run")
	}
	cfg.DryRun = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("dry-run without webhook secret rejected: %v", err)
	}
	if _, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("New dry-run: %v", err)
	}
}

func TestNeverBanList(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, func(c *Config) {
		c.AllowPrivateIPs = true
		c.NeverBan = []string{"203.0.113.0/24", "198.51.100.7", "2001:db8::/32"}
	})
	cases := []struct {
		name    string
		ip      string
		allowed bool
	}{
		{"cidr membership", "203.0.113.5", false},
		{"outside cidr", "203.0.114.5", true},
		{"single ip", "198.51.100.7", false},
		{"ipv6 cidr", "2001:db8::1", false},
		{"mapped v4 in cidr", "::ffff:203.0.113.5", false},
		{"private allowed and not listed", "10.1.2.3", true},
	}
	accepted := 0
	for _, tc := range cases {
		rec := postEvent(t, b.Handler(), classifiedEvent(tc.ip, "ai-agent", "high", ""), nil)
		if tc.allowed {
			accepted++
			if rec.Code != http.StatusAccepted {
				t.Errorf("%s: status = %d body=%s", tc.name, rec.Code, rec.Body.String())
			}
			continue
		}
		if rec.Code != http.StatusOK || !containsAll(rec.Body.String(), "never-ban list") {
			t.Errorf("%s: status = %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
	if _, _, alerts, _ := f.snapshot(); len(alerts) != accepted {
		t.Fatalf("alerts = %d, want %d", len(alerts), accepted)
	}

	bad := Config{
		ListenAddr:       "127.0.0.1:0",
		LAPIURL:          "http://127.0.0.1:1",
		MachineID:        "agent-trap",
		Password:         "pw",
		WebhookSecret:    "secret",
		Categories:       []string{"ai-agent"},
		MinConfidence:    "medium",
		DecisionType:     "ban",
		DecisionDuration: "4h",
		DedupeWindow:     time.Minute,
		NeverBan:         []string{"203.0.113.0/33"},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid never-ban CIDR accepted")
	}
}

func TestLAPIBudgetBelowEngineWebhookTimeout(t *testing.T) {
	// The engine's webhook timeout is 5s; the bridge must finish (or fail)
	// before the engine retries.
	if lapiCallBudget >= 5*time.Second {
		t.Fatalf("lapiCallBudget = %s, must be below 5s", lapiCallBudget)
	}
}

func TestInFlightReturns503AndRetryWorks(t *testing.T) {
	start := make(chan struct{}, 1)
	release := make(chan struct{})
	f := &fakeLAPI{
		startAlert:   start,
		releaseAlert: release,
		alertStatus:  http.StatusInternalServerError,
	}
	b := newTestBridge(t, f, nil)
	ev := classifiedEvent("203.0.113.20", "ai-agent", "high", "")
	body, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ts := time.Now().Unix()
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "http://bridge.test/hook", bytes.NewReader(body))
		req.Header.Set("X-Agent-Trap-Timestamp", fmt.Sprint(ts))
		req.Header.Set("X-Agent-Trap-Signature", sign(testWebhookSecret, ts, body))
		rec := httptest.NewRecorder()
		b.Handler().ServeHTTP(rec, req)
		firstDone <- rec
	}()
	select {
	case <-start:
	case <-time.After(2 * time.Second):
		t.Fatal("first LAPI call did not start")
	}

	retry := postEvent(t, b.Handler(), ev, nil)
	if retry.Code != http.StatusServiceUnavailable {
		t.Fatalf("in-flight status = %d body=%s", retry.Code, retry.Body.String())
	}
	if retry.Header().Get("Retry-After") == "" {
		t.Fatal("in-flight response is missing Retry-After")
	}

	close(release)
	var first *httptest.ResponseRecorder
	select {
	case first = <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not finish")
	}
	if first.Code != http.StatusBadGateway {
		t.Fatalf("failed first call status = %d body=%s", first.Code, first.Body.String())
	}

	f.setAlertStatus(0)
	final := postEvent(t, b.Handler(), ev, nil)
	if final.Code != http.StatusAccepted {
		t.Fatalf("retry after failure status = %d body=%s", final.Code, final.Body.String())
	}
	if _, _, alerts, _ := f.snapshot(); len(alerts) != 1 {
		t.Fatalf("alerts = %d, want 1", len(alerts))
	}
}

func TestDryRunDoesNotCallLAPI(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, func(c *Config) { c.DryRun = true })
	rec := postEvent(t, b.Handler(), classifiedEvent("203.0.113.16", "ai-agent", "high", ""), nil)
	if rec.Code != http.StatusAccepted || !containsAll(rec.Body.String(), `"dryRun":true`) {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if logins, calls, _, _ := f.snapshot(); logins != 0 || calls != 0 {
		t.Fatalf("LAPI called in dry-run: logins=%d calls=%d", logins, calls)
	}
}

func TestBadRequestsAndHealth(t *testing.T) {
	f := &fakeLAPI{}
	b := newTestBridge(t, f, nil)
	h := b.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://bridge.test/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://bridge.test/hook", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /hook = %d", rec.Code)
	}
	badBody := []byte("{not json")
	ts := time.Now().Unix()
	req := httptest.NewRequest(http.MethodPost, "http://bridge.test/hook", bytes.NewReader(badBody))
	req.Header.Set("X-Agent-Trap-Timestamp", fmt.Sprint(ts))
	req.Header.Set("X-Agent-Trap-Signature", sign(testWebhookSecret, ts, badBody))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid json = %d", rec.Code)
	}
}

func TestFromEnv(t *testing.T) {
	env := map[string]string{
		"AGENT_TRAP_CROWDSEC_MACHINE_ID":     "agent-trap",
		"AGENT_TRAP_CROWDSEC_PASSWORD":       "pw",
		"AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET": "webhook-secret",
	}
	cfg, err := FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8099" || cfg.LAPIURL != "http://127.0.0.1:8080" ||
		cfg.DecisionType != "ban" || cfg.DecisionDuration != "4h" ||
		cfg.DedupeWindow != 5*time.Minute || cfg.MinConfidence != "medium" ||
		len(cfg.Categories) != 1 || cfg.Categories[0] != "ai-agent" ||
		len(cfg.NeverBan) != 0 {
		t.Fatalf("defaults = %+v", cfg)
	}

	env["AGENT_TRAP_CROWDSEC_CATEGORIES"] = "ai-agent, scanner"
	env["AGENT_TRAP_CROWDSEC_MIN_CONFIDENCE"] = "high"
	env["AGENT_TRAP_CROWDSEC_TYPE"] = "captcha"
	env["AGENT_TRAP_CROWDSEC_DURATION"] = "30m"
	env["AGENT_TRAP_CROWDSEC_DEDUPE"] = "2m"
	env["AGENT_TRAP_CROWDSEC_DRY_RUN"] = "true"
	env["AGENT_TRAP_CROWDSEC_ALLOW_PRIVATE_IPS"] = "1"
	env["AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET"] = "secret"
	env["AGENT_TRAP_CROWDSEC_LISTEN"] = "0.0.0.0:9999"
	env["AGENT_TRAP_CROWDSEC_NEVER_BAN"] = "203.0.113.0/24, 198.51.100.7, 2001:db8::/32"
	cfg, err = FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("FromEnv full: %v", err)
	}
	if len(cfg.Categories) != 2 || cfg.Categories[1] != "scanner" || cfg.MinConfidence != "high" ||
		cfg.DecisionType != "captcha" || cfg.DecisionDuration != "30m" ||
		cfg.DedupeWindow != 2*time.Minute || !cfg.DryRun || !cfg.AllowPrivateIPs ||
		cfg.WebhookSecret != "secret" || cfg.ListenAddr != "0.0.0.0:9999" ||
		len(cfg.NeverBan) != 3 || cfg.NeverBan[0] != "203.0.113.0/24" ||
		cfg.NeverBan[1] != "198.51.100.7" || cfg.NeverBan[2] != "2001:db8::/32" {
		t.Fatalf("parsed = %+v", cfg)
	}

	missing := map[string]string{
		"AGENT_TRAP_CROWDSEC_MACHINE_ID": "m",
		"AGENT_TRAP_CROWDSEC_PASSWORD":   "pw",
	}
	if _, err := FromEnv(func(k string) string { return missing[k] }); err == nil {
		t.Fatal("missing webhook secret accepted without dry-run")
	}
	missing["AGENT_TRAP_CROWDSEC_DRY_RUN"] = "true"
	if _, err := FromEnv(func(k string) string { return missing[k] }); err != nil {
		t.Fatalf("dry-run without webhook secret rejected: %v", err)
	}
	delete(missing, "AGENT_TRAP_CROWDSEC_DRY_RUN")

	bad := map[string]string{
		"AGENT_TRAP_CROWDSEC_MACHINE_ID":     "m",
		"AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET": "secret",
	}
	if _, err := FromEnv(func(k string) string { return bad[k] }); err == nil {
		t.Fatal("missing password accepted")
	}
	bad["AGENT_TRAP_CROWDSEC_PASSWORD"] = "pw"
	bad["AGENT_TRAP_CROWDSEC_CATEGORIES"] = "bogus"
	if _, err := FromEnv(func(k string) string { return bad[k] }); err == nil {
		t.Fatal("unknown category accepted")
	}
	delete(bad, "AGENT_TRAP_CROWDSEC_CATEGORIES")
	bad["AGENT_TRAP_CROWDSEC_DRY_RUN"] = "maybe"
	if _, err := FromEnv(func(k string) string { return bad[k] }); err == nil {
		t.Fatal("invalid bool accepted")
	}
	delete(bad, "AGENT_TRAP_CROWDSEC_DRY_RUN")
	bad["AGENT_TRAP_CROWDSEC_NEVER_BAN"] = "not-an-ip"
	if _, err := FromEnv(func(k string) string { return bad[k] }); err == nil {
		t.Fatal("invalid never-ban entry accepted")
	}
}
