// Package crowdsecbridge receives agent-trap webhook alerts and turns
// classified AI-agent (or other configured category) sessions into CrowdSec
// decisions through the Local API.
package crowdsecbridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	maxWebhookBody = 1 << 20
	decisionOrigin = "agent-trap"
	lapiCallBudget = 15 * time.Second
)

type alertInfo struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

type webhookEvent struct {
	Type      string         `json:"type"`
	IP        string         `json:"ip"`
	Category  string         `json:"category"`
	SessionID string         `json:"sessionId"`
	Host      string         `json:"host"`
	Alert     *alertInfo     `json:"alert"`
	Data      map[string]any `json:"data"`
}

// Bridge is the HTTP handler for agent-trap webhook deliveries.
type Bridge struct {
	cfg  Config
	lapi *lapiClient
	log  *slog.Logger
	now  func() time.Time

	mu      sync.Mutex
	decided map[string]time.Time
}

// New validates the configuration and builds a bridge.
func New(cfg Config, log *slog.Logger) (*Bridge, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	now := time.Now
	return &Bridge{
		cfg:     cfg,
		lapi:    newLAPIClient(cfg.LAPIURL, cfg.MachineID, cfg.Password, now),
		log:     log,
		now:     now,
		decided: make(map[string]time.Time),
	}, nil
}

// Handler returns the HTTP handler with POST /hook and GET /healthz.
func (b *Bridge) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/hook", b.handleHook)
	return mux
}

func (b *Bridge) handleHook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "could not read body"})
		return
	}
	if b.cfg.WebhookSecret != "" {
		ok := VerifySignature(
			b.cfg.WebhookSecret,
			body,
			r.Header.Get("X-Agent-Trap-Timestamp"),
			r.Header.Get("X-Agent-Trap-Signature"),
			b.now(),
		)
		if !ok {
			b.log.Warn("webhook signature rejected")
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid signature"})
			return
		}
	}

	var ev webhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}

	decision, category, skip := b.decisionFor(ev)
	if skip != "" {
		writeJSON(w, http.StatusOK, map[string]any{"accepted": false, "skipped": skip})
		return
	}

	if !b.claim(decision.Value) {
		writeJSON(w, http.StatusOK, map[string]any{"accepted": false, "skipped": "deduplicated"})
		return
	}

	if b.cfg.DryRun {
		b.log.Info("dry-run: would create CrowdSec decision",
			"ip", decision.Value, "category", category,
			"type", decision.Type, "duration", decision.Duration,
		)
		writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "dryRun": true})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), lapiCallBudget)
	defer cancel()
	if err := b.lapi.CreateDecision(ctx, decision, formatMessage(ev, category)); err != nil {
		b.release(decision.Value)
		b.log.Error("CrowdSec decision failed",
			"ip", decision.Value, "category", category, "error", err,
		)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "crowdsec unavailable"})
		return
	}
	b.log.Info("CrowdSec decision created",
		"ip", decision.Value, "category", category,
		"type", decision.Type, "duration", decision.Duration,
		"scenario", decision.Scenario,
	)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"accepted": true,
		"decision": decision.Type,
		"scenario": decision.Scenario,
	})
}

// decisionFor returns a decision and category, or a non-empty skip reason.
func (b *Bridge) decisionFor(ev webhookEvent) (Decision, string, string) {
	if ev.Type != "alert" {
		return Decision{}, "", "not an alert event"
	}
	if ev.Alert == nil || ev.Alert.Rule != "classified" {
		return Decision{}, "", "not a classified alert"
	}
	category := ev.Category
	if category == "" && ev.Data != nil {
		category, _ = ev.Data["category"].(string)
	}
	if !b.categoryAllowed(category) {
		return Decision{}, "", "category not configured"
	}
	confidence := ""
	if ev.Data != nil {
		confidence, _ = ev.Data["confidence"].(string)
	}
	if confidence != "" && !confidenceAtLeast(confidence, b.cfg.MinConfidence) {
		return Decision{}, "", "confidence below threshold"
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ev.IP))
	if err != nil {
		return Decision{}, "", "invalid IP"
	}
	addr = addr.Unmap()
	if !b.cfg.AllowPrivateIPs && !isPublicAddr(addr) {
		return Decision{}, "", "non-public IP"
	}
	return Decision{
		Duration: b.cfg.DecisionDuration,
		Scope:    "Ip",
		Value:    addr.String(),
		Type:     b.cfg.DecisionType,
		Scenario: decisionOrigin + "/" + category,
		Origin:   decisionOrigin,
	}, category, ""
}

func (b *Bridge) categoryAllowed(category string) bool {
	for _, c := range b.cfg.Categories {
		if c == category {
			return true
		}
	}
	return false
}

func confidenceAtLeast(got, min string) bool {
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	g, ok := rank[got]
	if !ok {
		return false
	}
	return g >= rank[min]
}

func isPublicAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsMulticast() {
		return false
	}
	return !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast()
}

// claim records an IP for the dedupe window. It returns false when the IP is
// already inside its window or another decision is in flight.
func (b *Bridge) claim(ip string) bool {
	if b.cfg.DedupeWindow <= 0 {
		return true
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.decided) > 10000 {
		for k, t := range b.decided {
			if now.Sub(t) >= b.cfg.DedupeWindow {
				delete(b.decided, k)
			}
		}
	}
	if t, ok := b.decided[ip]; ok && now.Sub(t) < b.cfg.DedupeWindow {
		return false
	}
	b.decided[ip] = now
	return true
}

func (b *Bridge) release(ip string) {
	if b.cfg.DedupeWindow <= 0 {
		return
	}
	b.mu.Lock()
	delete(b.decided, ip)
	b.mu.Unlock()
}

func formatMessage(ev webhookEvent, category string) string {
	names := map[string]string{
		"ai-agent": "AI agent",
		"scanner":  "vulnerability scanner",
		"human":    "human visitor",
		"crawler":  "crawler",
	}
	name := names[category]
	if name == "" {
		name = category
	}
	confidence := ""
	tool := ""
	sessionID := truncate(ev.SessionID, 64)
	host := truncate(ev.Host, 120)
	if ev.Data != nil {
		confidence, _ = ev.Data["confidence"].(string)
		tool, _ = ev.Data["tool"].(string)
	}
	var b strings.Builder
	b.WriteString("agent-trap: session classified as ")
	b.WriteString(name)
	if tool != "" {
		b.WriteString(" (")
		b.WriteString(truncate(tool, 60))
		b.WriteString(")")
	}
	if confidence != "" {
		b.WriteString(", ")
		b.WriteString(truncate(confidence, 12))
		b.WriteString(" confidence")
	}
	if host != "" {
		b.WriteString(" on ")
		b.WriteString(host)
	}
	if sessionID != "" {
		b.WriteString(" [session ")
		b.WriteString(sessionID)
		b.WriteString("]")
	}
	return b.String()
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
