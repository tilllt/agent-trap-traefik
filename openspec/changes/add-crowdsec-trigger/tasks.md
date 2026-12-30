# Tasks: CrowdSec trigger bridge

## 1. Bridge implementation

- [x] 1.1 `internal/crowdsecbridge`: env config with validation, webhook HMAC
  verification, classified-alert filtering by category/confidence/IP.
- [x] 1.2 CrowdSec LAPI client: machine login, JWT cache with expiry, `401`
  re-login retry, `POST /v1/alerts` decision (origin `agent-trap`, scenario
  `agent-trap/<category>`, scope `Ip`, type/duration configurable).
- [x] 1.3 Per-IP dedupe window with release on failure; private/loopback IP
  guard; body limit; dry-run; privacy-preserving logs.
- [x] 1.4 Standalone command `cmd/agent-trap-crowdsec` with graceful shutdown
  and `/healthz`.

## 2. Tests

- [x] 2.1 Unit tests (fake LAPI): decision payload, filtering, signature,
  dedupe, 401 token refresh, 500 retryable failure, dry-run, config validation,
  health/method/JSON errors.
- [x] 2.2 Real CrowdSec 1.8.3 Local API: signed classified alert produced a
  decision visible in `cscli decisions list` (Source `agent-trap`, Reason
  `agent-trap/ai-agent`).
- [x] 2.3 End-to-end: real agent-trap engine (webhook sink with secret) +
  `agent-trap simulate --as agent` (classified `ai-agent`, high confidence) →
  signed webhook → bridge → CrowdSec decision.

## 3. Documentation

- [x] 3.1 README section: CrowdSec machine setup, bridge env vars, engine
  webhook configuration, dry-run, category options, container usage.
- [x] 3.2 OpenSpec capability `crowdsec-trigger` and change delta.
