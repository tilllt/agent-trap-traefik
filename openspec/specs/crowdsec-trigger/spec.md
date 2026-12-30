# CrowdSec trigger

## Purpose

Turn agent-trap's classification of a session as an AI agent (or another
configured category) into a CrowdSec decision, so existing CrowdSec bouncers
(firewall, Traefik, etc.) enforce it. The bridge consumes agent-trap's existing
webhook alert stream and creates decisions through the CrowdSec Local API; it
does not parse traffic or duplicate detection logic.

## Requirements

### Requirement: Signed webhook intake

The bridge SHALL accept agent-trap webhook deliveries as `POST /hook` (bounded
to 1 MiB) and expose `GET /healthz`. When a webhook secret is configured it
SHALL verify `X-Agent-Trap-Timestamp` and
`X-Agent-Trap-Signature: v1=<HMAC-SHA256(secret, "<timestamp>.<rawBody>")>`
with a five-minute timestamp tolerance, rejecting missing, stale or invalid
signatures with `401`. Non-POST requests to `/hook` SHALL return `405` and
malformed JSON SHALL return `400`.

#### Scenario: Valid signed delivery is accepted

- **GIVEN** a bridge configured with a webhook secret
- **WHEN** agent-trap delivers a correctly signed classified alert
- **THEN** the bridge processes it and answers `202`

#### Scenario: Unsigned or tampered delivery is rejected

- **GIVEN** a bridge configured with a webhook secret
- **WHEN** a request has no signature, a wrong signature, or a timestamp more
  than five minutes old
- **THEN** the bridge returns `401` and creates no decision

### Requirement: Only classified configured sessions trigger a decision

The bridge SHALL trigger only for events with `type: "alert"` and
`alert.rule: "classified"` whose category is in the configured list (default:
`ai-agent`) and whose confidence is at least the configured minimum (default:
`medium`; `low`/`medium`/`high`). Other event types, alert rules, categories or
lower-confidence classifications SHALL be acknowledged without calling the
CrowdSec API. The client IP SHALL be a valid address; private, loopback,
link-local, multicast and unspecified addresses SHALL be ignored unless
explicitly allowed.

#### Scenario: AI agent classification triggers

- **GIVEN** default configuration (`categories: [ai-agent]`, `min medium`)
- **WHEN** agent-trap sends a classified alert with category `ai-agent`,
  confidence `high`, and a public IP
- **THEN** the bridge creates a CrowdSec decision for that IP

#### Scenario: Scanner classification is not triggered by default

- **GIVEN** default configuration
- **WHEN** agent-trap sends a classified alert with category `scanner`
- **THEN** the bridge acknowledges it without creating a decision

#### Scenario: Scanner classification can be enabled

- **GIVEN** `categories: [ai-agent, scanner]`
- **WHEN** agent-trap sends a classified `scanner` alert
- **THEN** the bridge creates a decision with scenario `agent-trap/scanner`

#### Scenario: Private addresses are ignored unless allowed

- **GIVEN** default configuration without private-IP allowance
- **WHEN** a classified alert carries `127.0.0.1` or `10.1.2.3`
- **THEN** no decision is created; with the allow setting they are accepted

### Requirement: Decision is created through the CrowdSec Local API

The bridge SHALL authenticate with CrowdSec machine credentials via
`POST /v1/watchers/login`, cache the JWT until shortly before expiry, and
re-authenticate once if `/v1/alerts` returns `401`. It SHALL post an alert to
`POST /v1/alerts` containing one decision with origin `agent-trap`, scope
`Ip`, the client IP as value, the configured type (default `ban`) and duration
(default `4h`), scenario `agent-trap/<category>`, and a message naming the
category, confidence, tool and host when present. Success SHALL answer `202`;
an unreachable or rejecting Local API SHALL answer `502`. In dry-run mode the
bridge SHALL NOT call the Local API and SHALL answer `202` with `dryRun: true`.

#### Scenario: AI alert becomes a ban

- **GIVEN** a reachable CrowdSec Local API and valid machine credentials
- **WHEN** a classified `ai-agent` alert for `203.0.113.9` arrives
- **THEN** CrowdSec receives one alert whose decision has scope `Ip`, value
  `203.0.113.9`, type `ban`, duration `4h`, scenario `agent-trap/ai-agent` and
  origin `agent-trap`, and the bridge answers `202`

#### Scenario: Expired token is refreshed

- **GIVEN** a cached token that CrowdSec rejects with `401`
- **WHEN** the bridge submits a decision
- **THEN** it logs in again with the machine credentials, retries once and
  creates the decision without surfacing an error to the webhook sender

#### Scenario: CrowdSec failure is retryable

- **GIVEN** the Local API responds with `500` or is unreachable
- **WHEN** a decision is submitted
- **THEN** the bridge answers `502` and does not mark the IP as recently
  decided, so the next delivery can retry

#### Scenario: Dry run creates nothing

- **GIVEN** dry-run enabled
- **WHEN** a matching classified alert arrives
- **THEN** the bridge logs the would-be decision, answers `202` with
  `dryRun: true`, and makes no Local API request

### Requirement: Repeated decisions for one IP are suppressed

Within the configured dedupe window (default five minutes) the bridge SHALL
create at most one decision per IP and answer later deliveries with `200` and
`deduplicated`. Different IPs SHALL be independent, and a failed Local API call
SHALL release the claim.

#### Scenario: Duplicate alert does not create a second ban

- **GIVEN** a five-minute dedupe window
- **WHEN** two matching alerts for the same IP arrive within the window
- **THEN** CrowdSec receives one alert and the second delivery is skipped

#### Scenario: A different IP is not suppressed

- **GIVEN** an IP already decided within the window
- **WHEN** a matching alert for another IP arrives
- **THEN** a new decision is created immediately

### Requirement: Operationally safe defaults

Credentials and JWTs SHALL NOT be logged. Logs SHALL record no user agent or
path; they SHALL record only the decision fields needed to audit (IP, category,
type, duration, scenario). Configuration SHALL be read from
`AGENT_TRAP_CROWDSEC_*` environment variables with validation of URLs,
categories, confidence, duration and intervals; the local API call SHALL be
bounded by a timeout. The binary SHALL run standalone (`go build
./cmd/agent-trap-crowdsec`) and listen on `127.0.0.1:8099` by default.

#### Scenario: Configuration errors are rejected at startup

- **GIVEN** missing machine credentials, an unknown category, or an invalid
  duration/boolean
- **WHEN** the bridge starts
- **THEN** it exits with a clear configuration error instead of accepting
  deliveries
