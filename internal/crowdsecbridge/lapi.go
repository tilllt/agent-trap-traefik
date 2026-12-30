package crowdsecbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Decision is the subset of CrowdSec's decision model the bridge creates.
type Decision struct {
	Duration string `json:"duration"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Type     string `json:"type"`
	Scenario string `json:"scenario"`
	Origin   string `json:"origin"`
}

type alertSource struct {
	AsName   string `json:"as_name"`
	AsNumber string `json:"as_number"`
	CN       string `json:"cn"`
	IP       string `json:"ip"`
	Range    string `json:"range"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
}

type alertPayload struct {
	Capacity        int         `json:"capacity"`
	Decisions       []Decision  `json:"decisions"`
	Events          []any       `json:"events"`
	EventsCount     int         `json:"events_count"`
	Leakspeed       string      `json:"leakspeed"`
	Message         string      `json:"message"`
	ScenarioHash    string      `json:"scenario_hash"`
	Scenario        string      `json:"scenario"`
	ScenarioVersion string      `json:"scenario_version"`
	Simulated       bool        `json:"simulated"`
	Source          alertSource `json:"source"`
	StartAt         string      `json:"start_at"`
	StopAt          string      `json:"stop_at"`
	CreatedAt       string      `json:"created_at"`
	Remediation     bool        `json:"remediation"`
	Kind            string      `json:"kind"`
}

type loginRequest struct {
	MachineID string `json:"machine_id"`
	Password  string `json:"password"`
}

type loginResponse struct {
	Code   int    `json:"code"`
	Expire string `json:"expire"`
	Token  string `json:"token"`
}

// lapiClient talks to CrowdSec's Local API as a registered machine.
type lapiClient struct {
	baseURL  string
	machine  string
	password string
	http     *http.Client
	now      func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

const lapiTimeout = 5 * time.Second

func newLAPIClient(baseURL, machine, password string, now func() time.Time) *lapiClient {
	if now == nil {
		now = time.Now
	}
	return &lapiClient{
		baseURL:  strings.TrimRight(baseURL, "/"),
		machine:  machine,
		password: password,
		http:     &http.Client{Timeout: lapiTimeout},
		now:      now,
	}
}

// CreateDecision posts an alert with a decision to POST /v1/alerts. It logs in
// on demand, caches the JWT until shortly before expiry, and retries once after
// a 401 with a fresh login.
func (c *lapiClient) CreateDecision(
	ctx context.Context,
	decision Decision,
	message string,
) error {
	now := c.now().UTC()
	stamp := now.Format(time.RFC3339)
	payload := []alertPayload{{
		Capacity:        0,
		Decisions:       []Decision{decision},
		Events:          []any{},
		EventsCount:     1,
		Leakspeed:       "0",
		Message:         message,
		ScenarioHash:    "",
		Scenario:        decision.Scenario,
		ScenarioVersion: "",
		Simulated:       false,
		Source: alertSource{
			IP:    decision.Value,
			Scope: decision.Scope,
			Value: decision.Value,
		},
		StartAt:     stamp,
		StopAt:      stamp,
		CreatedAt:   stamp,
		Remediation: true,
		Kind:        decision.Origin,
	}}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	for attempt := 0; attempt < 2; attempt++ {
		token, err := c.getToken(ctx)
		if err != nil {
			return err
		}
		status, respBody, err := c.post(ctx, "/v1/alerts", body, token)
		if err != nil {
			return err
		}
		if status == http.StatusUnauthorized && attempt == 0 {
			c.invalidateToken(token)
			continue
		}
		if status < 200 || status >= 300 {
			return fmt.Errorf("crowdsec LAPI /v1/alerts returned %d: %s", status, snippet(respBody))
		}
		return nil
	}
	return fmt.Errorf("crowdsec LAPI /v1/alerts returned 401 after a fresh login")
}

func (c *lapiClient) getToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && (c.expires.IsZero() || c.now().Before(c.expires.Add(-30*time.Second))) {
		return c.token, nil
	}
	reqBody, err := json.Marshal(loginRequest{MachineID: c.machine, Password: c.password})
	if err != nil {
		return "", err
	}
	status, respBody, err := c.post(ctx, "/v1/watchers/login", reqBody, "")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("crowdsec LAPI login returned %d: %s", status, snippet(respBody))
	}
	var lr loginResponse
	if err := json.Unmarshal(respBody, &lr); err != nil {
		return "", fmt.Errorf("crowdsec LAPI login response: %w", err)
	}
	if lr.Token == "" {
		return "", fmt.Errorf("crowdsec LAPI login returned an empty token")
	}
	c.token = lr.Token
	c.expires = time.Time{}
	if lr.Expire != "" {
		if exp, err := time.Parse(time.RFC3339, lr.Expire); err == nil {
			c.expires = exp
		}
	}
	return c.token, nil
}

func (c *lapiClient) invalidateToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
		c.expires = time.Time{}
	}
}

func (c *lapiClient) post(
	ctx context.Context,
	path string,
	body []byte,
	token string,
) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, respBody, nil
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
