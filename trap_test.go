package traefik

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type engineStub struct {
	mu     sync.Mutex
	calls  []map[string]string
	status int
	body   string
	server *httptest.Server
}

func newEngineStub(t *testing.T) *engineStub {
	t.Helper()
	e := &engineStub{status: http.StatusOK, body: "engine-decoy"}
	e.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.calls = append(e.calls, map[string]string{
			"method": r.Method,
			"path":   r.URL.Path,
			"query":  r.URL.RawQuery,
			"host":   r.Host,
			"xff":    r.Header.Get("X-Forwarded-For"),
			"body":   string(b),
		})
		status, body := e.status, e.body
		e.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(e.server.Close)
	return e
}

func (e *engineStub) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func (e *engineStub) last() map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) == 0 {
		return nil
	}
	return e.calls[len(e.calls)-1]
}

type adminStub struct {
	mu     sync.Mutex
	regex  string
	token  string
	mounts map[string]string
	calls  int
	sawBad bool
	down   bool
}

func (a *adminStub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/trap-paths" {
			http.NotFound(w, r)
			return
		}
		a.mu.Lock()
		a.calls++
		if a.token != "" && r.Header.Get("Authorization") != "Bearer "+a.token {
			a.sawBad = true
			a.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if a.down {
			a.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		payload := map[string]any{
			"patterns":        []string{"/.env"},
			"regex":           a.regex,
			"caseInsensitive": true,
			"count":           1,
			"mounts":          a.mounts,
		}
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	})
}

func (a *adminStub) setRegex(s string) {
	a.mu.Lock()
	a.regex = s
	a.mu.Unlock()
}

func (a *adminStub) setDown(down bool) {
	a.mu.Lock()
	a.down = down
	a.mu.Unlock()
}

func newMiddleware(t *testing.T, cfg *Config, next http.Handler) http.Handler {
	t.Helper()
	h, err := New(context.Background(), next, cfg, "agenttrap")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func originOK(body string, hits *int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		w.Header().Set("X-Origin", "yes")
		_, _ = io.WriteString(w, body)
	})
}

func TestTrapPathIsForwardedToEngineAndNotToOrigin(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	origin := originOK("origin", &originHits)
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^(?:/\.env|/wp-login\.php)/?$`,
	}, origin)

	req := httptest.NewRequest(http.MethodGet, "http://app.example/.env?x=1", nil)
	req.Header.Set("User-Agent", "nuclei")
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "engine-decoy" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&originHits); got != 0 {
		t.Fatalf("origin was called %d times", got)
	}
	last := engine.last()
	if last["path"] != "/.env" || last["query"] != "x=1" || last["host"] != "app.example" {
		t.Fatalf("engine saw %#v", last)
	}
	if last["xff"] != "203.0.113.7" {
		t.Fatalf("xff = %q", last["xff"])
	}
	if rec.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("decoy response has no X-Robots-Tag")
	}
}

func TestTrapPathForwardsMethodBodyAndDropsFingerprintHeaders(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^/wp-login\.php$`,
	}, originOK("origin", &originHits))

	req := httptest.NewRequest(http.MethodPost, "http://app.example/wp-login.php", strings.NewReader("log=admin&pwd=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-JA3", "abcdef")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || atomic.LoadInt32(&originHits) != 0 {
		t.Fatalf("unexpected status %d origin %d", rec.Code, originHits)
	}
	last := engine.last()
	if last["method"] != http.MethodPost || last["body"] != "log=admin&pwd=x" {
		t.Fatalf("engine saw %#v", last)
	}
}

func TestNonTrapRequestsPassThroughUnchanged(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^(?:/\.env)/?$`,
	}, originOK("origin-body", &originHits))

	req := httptest.NewRequest(http.MethodPost, "http://app.example/api/orders?a=1", strings.NewReader("payload"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "origin-body" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Origin") != "yes" {
		t.Fatalf("origin response header lost")
	}
	if engine.count() != 0 || atomic.LoadInt32(&originHits) != 1 {
		t.Fatalf("engine=%d origin=%d", engine.count(), originHits)
	}
}

func TestExcludePathsAlwaysPassThrough(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		// Matches everything on purpose: excludes must still win.
		TrapRegex:    `^/.*$`,
		ExcludePaths: []string{"/probe-only"},
	}, originOK("origin", &originHits))

	for _, p := range []string{
		"/.well-known/acme-challenge/abc123",
		"/healthz",
		"/probe-only",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example"+p, nil))
		if rec.Body.String() != "origin" {
			t.Fatalf("%s was trapped: %q", p, rec.Body.String())
		}
	}
	if engine.count() != 0 {
		t.Fatalf("engine called %d times", engine.count())
	}
	if atomic.LoadInt32(&originHits) != 3 {
		t.Fatalf("origin hits = %d", originHits)
	}
}

func TestOptionsIsNeverTrapped(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	h := newMiddleware(t, &Config{EngineURL: engine.server.URL, TrapRegex: `^/.*$`}, originOK("origin", &originHits))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "http://app.example/.env", nil))
	if rec.Body.String() != "origin" || engine.count() != 0 {
		t.Fatalf("OPTIONS was trapped")
	}
}

func TestEngineDownReturnsPlainBadGateway(t *testing.T) {
	// A server that is already closed: every call fails.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	var originHits int32
	h := newMiddleware(t, &Config{EngineURL: deadURL, TrapRegex: `^(?:/\.env|/admin)/?$`}, originOK("origin", &originHits))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusBadGateway || strings.TrimSpace(body) != "Bad Gateway" {
		t.Fatalf("expected plain 502, got %d %q", rec.Code, body)
	}
	if strings.Contains(body, "APP_ENV") || strings.Contains(body, "AWS_") || strings.Contains(body, "DB_PASSWORD") {
		t.Fatalf("fallback must not fabricate credentials: %q", body)
	}
	if atomic.LoadInt32(&originHits) != 0 {
		t.Fatalf("trap path reached origin")
	}

	// Same plain response for every other trap path, still not the origin.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/admin", nil))
	if rec.Code != http.StatusBadGateway || atomic.LoadInt32(&originHits) != 0 {
		t.Fatalf("expected 502, got %d origin=%d", rec.Code, originHits)
	}

	// Non-trap traffic keeps working (fail-open).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/", nil))
	if rec.Body.String() != "origin" {
		t.Fatalf("origin unreachable for normal path: %q", rec.Body.String())
	}
}

func TestEffectiveRegexIsReadAndRefreshedFromAdminAPI(t *testing.T) {
	engine := newEngineStub(t)
	admin := &adminStub{
		regex:  `^(?:/one)/?$`,
		token:  "secret-token",
		mounts: map[string]string{"admin": "/_admin"},
	}
	adm := httptest.NewServer(admin.handler())
	t.Cleanup(adm.Close)

	var originHits int32
	origin := originOK("origin", &originHits)
	h := newMiddleware(t, &Config{
		EngineURL:        engine.server.URL,
		EngineAdminURL:   adm.URL,
		EnginePathsToken: "secret-token",
		RefreshInterval:  "40ms",
	}, origin)

	call := func(path string) string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example"+path, nil))
		return rec.Body.String()
	}
	if got := call("/one"); got != "engine-decoy" {
		t.Fatalf("/one = %q", got)
	}
	if admin.sawBad {
		t.Fatalf("admin token was not sent correctly")
	}

	admin.setRegex(`^(?:/two)/?$`)
	time.Sleep(60 * time.Millisecond)
	if got := call("/two"); got != "engine-decoy" {
		t.Fatalf("/two after refresh = %q", got)
	}
	if got := call("/one"); got != "origin" {
		t.Fatalf("/one after refresh = %q", got)
	}
}

func TestMazeEntryFollowsEngineMount(t *testing.T) {
	engine := newEngineStub(t)
	admin := &adminStub{
		regex:  `^(?:/\.env)/?$`,
		mounts: map[string]string{"admin": "/_admin"},
	}
	adm := httptest.NewServer(admin.handler())
	t.Cleanup(adm.Close)

	var originHits int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&originHits, 1)
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	h := newMiddleware(t, &Config{
		EngineURL:      engine.server.URL,
		EngineAdminURL: adm.URL,
		EscalateAfter:  2,
		HoldFor:        "1m",
		EscalateWindow: "1m",
	}, origin)

	send := func(ip, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://app.example"+path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", "python-requests/2.32")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	send("198.51.100.5", "/a")
	send("198.51.100.5", "/b")
	rec := send("198.51.100.5", "/c")
	if rec.Body.String() != "engine-decoy" {
		t.Fatalf("held client got %d %q", rec.Code, rec.Body.String())
	}
	if last := engine.last(); last == nil || last["path"] != "/_admin" {
		t.Fatalf("maze entry not taken from engine mounts: %#v", last)
	}
	if got := send("198.51.100.6", "/"); got.Body.String() != "ok" {
		t.Fatalf("other client affected: %q", got.Body.String())
	}
}

func TestEscalationDisabledByDefault(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&originHits, 1)
		w.WriteHeader(http.StatusNotFound)
	})
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^/\.env$`,
	}, origin)

	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://app.example/nope"+string(rune('a'+i)), nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.8")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("request %d status %d", i, rec.Code)
		}
	}
	if engine.count() != 0 || atomic.LoadInt32(&originHits) != 6 {
		t.Fatalf("engine=%d origin=%d", engine.count(), originHits)
	}
}

func TestExemptCookiePreventsEscalation(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&originHits, 1)
		w.WriteHeader(http.StatusNotFound)
	})
	h := newMiddleware(t, &Config{
		EngineURL:     engine.server.URL,
		TrapRegex:     `^/\.env$`,
		EscalateAfter: 2,
		HoldFor:       "1m",
		ExemptCookies: []string{"sid"},
	}, origin)

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://app.example/nope"+string(rune('a'+i)), nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.9")
		req.AddCookie(&http.Cookie{Name: "sid", Value: "real-session"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("request %d status %d", i, rec.Code)
		}
	}
	if engine.count() != 0 {
		t.Fatalf("exempt client was trapped")
	}
}

func TestStateTableIsBounded(t *testing.T) {
	engine := newEngineStub(t)
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mw := newMiddleware(t, &Config{
		EngineURL:     engine.server.URL,
		TrapRegex:     `^/\.env$`,
		EscalateAfter: 100,
		MaxSessions:   3,
	}, origin)
	p := mw.(*plugin)

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://app.example/nope", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
	}
	p.stateMu.Lock()
	n := len(p.states)
	p.stateMu.Unlock()
	if n > 3 {
		t.Fatalf("state table grew to %d, cap is 3", n)
	}
}

func TestConfigValidation(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	cases := []struct {
		name string
		cfg  *Config
		ok   bool
	}{
		{"nothing configured", &Config{}, false},
		{"bad engine url", &Config{EngineURL: "://x"}, false},
		{"bad admin url", &Config{EngineAdminURL: "not-a-url"}, false},
		{"bad regex", &Config{TrapRegex: "("}, false},
		{"bad timeout", &Config{TrapRegex: "/x", EngineTimeout: "soon"}, false},
		{"bad connect timeout", &Config{TrapRegex: "/x", ConnectTimeout: "soon"}, false},
		{"bad paths timeout", &Config{TrapRegex: "/x", PathsTimeout: "0s"}, false},
		{"bad retry interval", &Config{TrapRegex: "/x", RetryInterval: "0s"}, false},
		{"bad refresh", &Config{TrapRegex: "/x", RefreshInterval: "0s"}, false},
		{"negative threshold", &Config{TrapRegex: "/x", EscalateAfter: -1}, false},
		{"regex only", &Config{TrapRegex: `^/\.env$`}, true},
		{"url only", &Config{EngineURL: "http://127.0.0.1:9"}, true},
		{"admin only", &Config{EngineAdminURL: "http://127.0.0.1:9"}, true},
	}
	for _, c := range cases {
		_, err := New(context.Background(), next, c.cfg, "agenttrap")
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: expected an error", c.name)
		}
	}
}

func TestTimeoutDefaultsCoverEngineDelay(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	p := newMiddleware(t, &Config{TrapRegex: `^/\.env$`}, next).(*plugin)
	if p.timeout != 40*time.Second {
		t.Fatalf("default engine timeout = %v, want 40s", p.timeout)
	}
	if p.timeout <= 24*time.Second {
		t.Fatalf("engine timeout must exceed the maximum intentional engine delay (24s)")
	}
	if p.connect != 2*time.Second {
		t.Fatalf("default connect timeout = %v, want 2s", p.connect)
	}
	if p.pathsTimeout != 2*time.Second {
		t.Fatalf("default paths timeout = %v, want 2s", p.pathsTimeout)
	}
	if p.retry != time.Second {
		t.Fatalf("default retry interval = %v, want 1s", p.retry)
	}

	// Explicit values override the defaults.
	p = newMiddleware(t, &Config{
		TrapRegex:      `^/\.env$`,
		EngineTimeout:  "35s",
		ConnectTimeout: "750ms",
		PathsTimeout:   "150ms",
		RetryInterval:  "250ms",
	}, next).(*plugin)
	if p.timeout != 35*time.Second || p.connect != 750*time.Millisecond ||
		p.pathsTimeout != 150*time.Millisecond || p.retry != 250*time.Millisecond {
		t.Fatalf("custom timeouts not applied: %v %v %v %v", p.timeout, p.connect, p.pathsTimeout, p.retry)
	}
}

func TestHangingAdminPortDoesNotHoldRequests(t *testing.T) {
	release := make(chan struct{})
	adm := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release // accepts the connection, never answers
	}))
	t.Cleanup(func() {
		close(release)
		adm.Close()
	})

	var originHits int32
	start := time.Now()
	h := newMiddleware(t, &Config{
		EngineAdminURL: adm.URL,
		EngineTimeout:  "1s",
		PathsTimeout:   "80ms",
		RetryInterval:  "40ms",
		// no trapRegex: while no regex is known, ensureFresh retries at retryInterval
	}, originOK("origin", &originHits))
	if init := time.Since(start); init > 500*time.Millisecond {
		t.Fatalf("New took %v with a hanging admin server; pathsTimeout was not used", init)
	}

	time.Sleep(50 * time.Millisecond) // let retryInterval pass so the request triggers a fetch
	reqStart := time.Now()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/", nil))
	elapsed := time.Since(reqStart)

	if rec.Body.String() != "origin" {
		t.Fatalf("normal request = %d %q", rec.Code, rec.Body.String())
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("request waited %v on a hanging admin server (pathsTimeout=80ms); "+
			"it must not wait for engineTimeout", elapsed)
	}
}

func TestFetchesQuicklyUntilFirstSuccess(t *testing.T) {
	engine := newEngineStub(t)
	admin := &adminStub{regex: `^(?:/\.env)/?$`, token: "t", down: true}
	adm := httptest.NewServer(admin.handler())
	t.Cleanup(adm.Close)

	var originHits int32
	h := newMiddleware(t, &Config{
		EngineURL:        engine.server.URL,
		EngineAdminURL:   adm.URL,
		EnginePathsToken: "t",
		RetryInterval:    "40ms",
		// no trapRegex: nothing is trapped until the first successful fetch
	}, originOK("origin", &originHits))

	call := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example"+path, nil))
		return rec
	}
	// The engine was down during New(): no regex yet, so everything passes.
	if got := call("/"); got.Body.String() != "origin" {
		t.Fatalf("before retry: %q", got.Body.String())
	}
	if got := call("/.env"); got.Body.String() != "origin" {
		t.Fatalf("no regex should exist yet, got %q", got.Body.String())
	}

	admin.setDown(false)
	time.Sleep(60 * time.Millisecond)
	if got := call("/.env"); got.Body.String() != "engine-decoy" {
		t.Fatalf("after retry: %d %q", got.Code, got.Body.String())
	}
	if engine.count() != 1 {
		t.Fatalf("engine calls = %d, want 1", engine.count())
	}
}

func TestStatusWriterKeepsFlusher(t *testing.T) {
	engine := newEngineStub(t)
	flushed := make(chan struct{}, 1)
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Errorf("wrapped writer no longer implements http.Flusher")
			return
		}
		_, _ = io.WriteString(w, "chunk")
		f.Flush()
		flushed <- struct{}{}
	})
	h := newMiddleware(t, &Config{
		EngineURL:     engine.server.URL,
		TrapRegex:     `^/\.env$`,
		EscalateAfter: 5,
	}, origin)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "chunk" {
		t.Fatalf("body %q", b)
	}
	select {
	case <-flushed:
	case <-time.After(time.Second):
		t.Fatalf("origin handler did not run")
	}
}

func TestLearnModeChecksAppBeforeTrapping(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&originHits, 1)
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "origin-admin")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "origin-404")
	})
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^(?:/\.env|/admin)$`,
		Learn:     true,
		LearnTTL:  "1h",
	}, origin)

	// The first request goes to the app, sees 404, and only counts as the first
	// miss; the path is armed after the second 404.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	if rec.Code != http.StatusNotFound || rec.Body.String() != "origin-404" {
		t.Fatalf("first request: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&originHits); got != 1 {
		t.Fatalf("origin hits after first request: %d", got)
	}
	if got := engine.count(); got != 0 {
		t.Fatalf("engine calls after first request: %d", got)
	}

	// Second 404 arms the path and still reaches the application.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	if rec.Code != http.StatusNotFound || rec.Body.String() != "origin-404" {
		t.Fatalf("second request: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&originHits); got != 2 {
		t.Fatalf("origin hits after second request: %d", got)
	}
	if got := engine.count(); got != 0 {
		t.Fatalf("engine calls after second request: %d", got)
	}

	// Third request is trapped.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "engine-decoy" {
		t.Fatalf("third request: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&originHits); got != 2 {
		t.Fatalf("origin hits after armed request: %d", got)
	}
	if got := engine.count(); got != 1 {
		t.Fatalf("engine calls after armed request: %d", got)
	}

	// /admin is owned by the app and must never be trapped.
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/admin", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "origin-admin" {
			t.Fatalf("/admin request %d: code=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}
	if got := engine.count(); got != 1 {
		t.Fatalf("engine calls after /admin: %d", got)
	}
	if got := atomic.LoadInt32(&originHits); got != 4 {
		t.Fatalf("origin hits after /admin: %d", got)
	}
}

func TestLearnModeIsMethodSpecific(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&originHits, 1)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "post-ok")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "get-404")
	})
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^/admin$`,
		Learn:     true,
	}, origin)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/admin", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("first GET: code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/admin", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second GET: code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/admin", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "engine-decoy" {
		t.Fatalf("third GET: code=%d body=%q", rec.Code, rec.Body.String())
	}
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://app.example/admin", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "post-ok" {
			t.Fatalf("POST %d: code=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}
	if got := engine.count(); got != 1 {
		t.Fatalf("engine calls: %d", got)
	}
	if got := atomic.LoadInt32(&originHits); got != 4 {
		t.Fatalf("origin hits: %d", got)
	}
}

func TestLearnModeTTLRechecksPath(t *testing.T) {
	engine := newEngineStub(t)
	var originHits int32
	var originStatus int32 = http.StatusNotFound
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&originHits, 1)
		code := int(atomic.LoadInt32(&originStatus))
		w.WriteHeader(code)
		if code == http.StatusOK {
			_, _ = io.WriteString(w, "app-now-owns")
			return
		}
		_, _ = io.WriteString(w, "missing")
	})
	h := newMiddleware(t, &Config{
		EngineURL: engine.server.URL,
		TrapRegex: `^/\.env$`,
		Learn:     true,
		LearnTTL:  "10s",
	}, origin)
	p := h.(*plugin)
	now := time.Unix(1700000000, 0)
	p.nowFunc = func() time.Time { return now }

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("first learn request: code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second learn request: code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "engine-decoy" {
		t.Fatalf("armed request: code=%d body=%q", rec.Code, rec.Body.String())
	}

	atomic.StoreInt32(&originStatus, http.StatusOK)
	now = now.Add(11 * time.Second)
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.example/.env", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "app-now-owns" {
			t.Fatalf("expired request %d: code=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}
	if got := engine.count(); got != 1 {
		t.Fatalf("engine calls: %d", got)
	}
	if got := atomic.LoadInt32(&originHits); got != 4 {
		t.Fatalf("origin hits: %d", got)
	}
}

func TestLearnTTLValidation(t *testing.T) {
	engine := newEngineStub(t)
	var hits int32
	for _, ttl := range []string{"soon", "0s", "-1s"} {
		_, err := New(context.Background(), originOK("ok", &hits), &Config{
			EngineURL: engine.server.URL,
			TrapRegex: `^/\.env$`,
			Learn:     true,
			LearnTTL:  ttl,
		}, "agenttrap")
		if err == nil || !strings.Contains(err.Error(), "learnTTL") {
			t.Fatalf("learnTTL %q: err=%v", ttl, err)
		}
	}
}

func TestLearnThresholdValidation(t *testing.T) {
	engine := newEngineStub(t)
	var hits int32
	_, err := New(context.Background(), originOK("ok", &hits), &Config{
		EngineURL:      engine.server.URL,
		TrapRegex:      `^/\.env$`,
		Learn:          true,
		LearnThreshold: -1,
	}, "agenttrap")
	if err == nil || !strings.Contains(err.Error(), "learnThreshold") {
		t.Fatalf("learnThreshold -1: err=%v", err)
	}
}
