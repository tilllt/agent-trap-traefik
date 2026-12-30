package crowdsecbridge

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Config configures the CrowdSec trigger bridge.
type Config struct {
	// ListenAddr is where the bridge accepts agent-trap webhook deliveries.
	ListenAddr string
	// LAPIURL is the CrowdSec Local API base URL.
	LAPIURL string
	// MachineID and Password are CrowdSec machine credentials that may create alerts/decisions.
	MachineID string
	Password  string
	// WebhookSecret verifies X-Agent-Trap-Signature on deliveries. Required
	// unless DryRun is enabled, in which case an empty secret is allowed.
	WebhookSecret string
	// Categories of classified sessions that trigger a decision. Default: ai-agent.
	Categories []string
	// MinConfidence is the lowest classification confidence that triggers. Default: medium.
	MinConfidence string
	// DecisionType is the CrowdSec decision type (ban, captcha, throttle...). Default: ban.
	DecisionType string
	// DecisionDuration is how long CrowdSec applies a decision. Default: 4h.
	DecisionDuration string
	// DedupeWindow suppresses repeated decisions for the same IP. Default: 5m.
	DedupeWindow time.Duration
	// DryRun logs what would happen without calling CrowdSec.
	DryRun bool
	// AllowPrivateIPs lets private/loopback addresses trigger decisions. Default false.
	AllowPrivateIPs bool
	// NeverBan lists IP addresses or CIDR prefixes that must never receive a
	// decision (for example proxy/CDN addresses or your own infrastructure).
	NeverBan []string
}

var knownCategories = map[string]bool{
	"ai-agent": true,
	"scanner":  true,
	"human":    true,
	"crawler":  true,
}

// FromEnv reads the bridge configuration from AGENT_TRAP_CROWDSEC_* variables.
func FromEnv(getenv func(string) string) (Config, error) {
	get := func(key string) string { return strings.TrimSpace(getenv(key)) }
	cfg := Config{
		ListenAddr:       get("AGENT_TRAP_CROWDSEC_LISTEN"),
		LAPIURL:          get("AGENT_TRAP_CROWDSEC_LAPI_URL"),
		MachineID:        get("AGENT_TRAP_CROWDSEC_MACHINE_ID"),
		Password:         get("AGENT_TRAP_CROWDSEC_PASSWORD"),
		WebhookSecret:    get("AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET"),
		MinConfidence:    get("AGENT_TRAP_CROWDSEC_MIN_CONFIDENCE"),
		DecisionType:     get("AGENT_TRAP_CROWDSEC_TYPE"),
		DecisionDuration: get("AGENT_TRAP_CROWDSEC_DURATION"),
	}
	for _, entry := range strings.Split(get("AGENT_TRAP_CROWDSEC_NEVER_BAN"), ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			cfg.NeverBan = append(cfg.NeverBan, entry)
		}
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8099"
	}
	if cfg.LAPIURL == "" {
		cfg.LAPIURL = "http://127.0.0.1:8080"
	}
	if cfg.MinConfidence == "" {
		cfg.MinConfidence = "medium"
	}
	if cfg.DecisionType == "" {
		cfg.DecisionType = "ban"
	}
	if cfg.DecisionDuration == "" {
		cfg.DecisionDuration = "4h"
	}
	categories := get("AGENT_TRAP_CROWDSEC_CATEGORIES")
	if categories == "" {
		cfg.Categories = []string{"ai-agent"}
	} else {
		for _, c := range strings.Split(categories, ",") {
			if c = strings.TrimSpace(c); c != "" {
				cfg.Categories = append(cfg.Categories, c)
			}
		}
	}
	dedupe := get("AGENT_TRAP_CROWDSEC_DEDUPE")
	if dedupe == "" {
		cfg.DedupeWindow = 5 * time.Minute
	} else {
		d, err := time.ParseDuration(dedupe)
		if err != nil {
			return cfg, fmt.Errorf("AGENT_TRAP_CROWDSEC_DEDUPE: %w", err)
		}
		cfg.DedupeWindow = d
	}
	var err error
	if cfg.DryRun, err = parseEnvBool("AGENT_TRAP_CROWDSEC_DRY_RUN", get("AGENT_TRAP_CROWDSEC_DRY_RUN")); err != nil {
		return cfg, err
	}
	if cfg.AllowPrivateIPs, err = parseEnvBool(
		"AGENT_TRAP_CROWDSEC_ALLOW_PRIVATE_IPS",
		get("AGENT_TRAP_CROWDSEC_ALLOW_PRIVATE_IPS"),
	); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseEnvBool(name, raw string) (bool, error) {
	switch strings.ToLower(raw) {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	default:
		return false, fmt.Errorf("%s: invalid boolean %q", name, raw)
	}
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen address is required")
	}
	u, err := url.Parse(c.LAPIURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("LAPI URL must be an absolute http(s) URL: %q", c.LAPIURL)
	}
	if strings.TrimSpace(c.MachineID) == "" {
		return errors.New("CrowdSec machine ID is required (AGENT_TRAP_CROWDSEC_MACHINE_ID)")
	}
	if c.Password == "" {
		return errors.New("CrowdSec machine password is required (AGENT_TRAP_CROWDSEC_PASSWORD)")
	}
	if strings.TrimSpace(c.WebhookSecret) == "" && !c.DryRun {
		return errors.New("webhook secret is required unless dry-run is enabled (AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET)")
	}
	if _, err := parseNeverBan(c.NeverBan); err != nil {
		return err
	}
	if len(c.Categories) == 0 {
		return errors.New("at least one category is required")
	}
	for _, cat := range c.Categories {
		if !knownCategories[cat] {
			return fmt.Errorf("unknown category %q (allowed: ai-agent, scanner, human, crawler)", cat)
		}
	}
	switch c.MinConfidence {
	case "low", "medium", "high":
	default:
		return fmt.Errorf("min confidence must be low, medium or high: %q", c.MinConfidence)
	}
	if strings.TrimSpace(c.DecisionType) == "" {
		return errors.New("decision type is required")
	}
	d, err := time.ParseDuration(c.DecisionDuration)
	if err != nil || d <= 0 {
		return fmt.Errorf("invalid decision duration %q", c.DecisionDuration)
	}
	if c.DedupeWindow < 0 {
		return errors.New("dedupe window must not be negative")
	}
	return nil
}

// parseNeverBan parses single addresses and CIDR prefixes into normalized
// prefixes. IPv4-mapped IPv6 addresses are unmapped to IPv4.
func parseNeverBan(entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("AGENT_TRAP_CROWDSEC_NEVER_BAN: invalid CIDR %q", raw)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("AGENT_TRAP_CROWDSEC_NEVER_BAN: invalid IP or CIDR %q", raw)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}
