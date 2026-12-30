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
to 1 MiB) and expose `GET /healthz`. It SHALL require a non-empty webhook secret
unless dry-run is enabled and SHALL reject the configuration at startup when the
secret is missing outside dry-run. With a secret configured it SHALL verify
`X-Agent-Trap-Timestamp` and
`X-Agent-Trap-Signature: v1=<HMAC-SHA256(secret, "<timestamp>.<rawBody>")>`
with a five-minute timestamp tolerance, rejecting missing, stale or invalid
signatures with `401`. In dry-run without a secret it SHALL skip signature
verification and log a warning. Non-POST requests to `/hook` SHALL return `405`
and malformed JSON SHALL return `400`.

#### Scenario: Valid signed delivery is accepted

- **GIVEN** a bridge configured with a webhook secret
- **WHEN** agent-trap delivers a correctly signed classified alert
- **THEN** the bridge processes it and answers `202`

#### Scenario: Unsigned or tampered delivery is rejected

- **GIVEN** a bridge configured with a webhook secret
- **WHEN** a request has no signature, a wrong signature, or a timestamp more
  than five minutes old
- **THEN** the bridge returns `401` and creates no decision

#### Scenario: Missing webhook secret is rejected outside dry-run

- **GIVEN** a configuration without a webhook secret and dry-run disabled
- **WHEN** the bridge validates its configuration at startup
- **THEN** it returns a configuration error and does not start

#### Scenario: Dry-run works without a webhook secret

- **GIVEN** a configuration without a webhook secret and dry-run enabled
- **WHEN** the bridge validates and processes a delivery
- **THEN** it starts, skips signature verification with a warning, and creates
  no CrowdSec decision

### Requirement: Only classified configured sessions trigger a decision

The bridge SHALL trigger only for events with `type: "alert"` and
`alert.rule: "classified"` whose category is in the configured list (default:
`ai-agent`) and whose confidence is at least the configured minimum (default:
`medium`; `low`/`medium`/`high`). Other event types, alert rules, categories or
lower-confidence classifications SHALL be acknowledged without calling the
CrowdSec API. The client IP SHALL be a valid address; addresses matching a
configured never-ban IP or CIDR SHALL be acknowledged with `200`, reason
`never-ban list`, without calling CrowdSec API. Invalid never-ban entries SHALL
fail configuration validation. Private, loopback, link-local, multicast and
unspecified addresses SHALL be ignored unless explicitly allowed.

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

#### Scenario: Never-ban addresses and CIDRs are skipped

- **GIVEN** `never-ban` configured with an address and a CIDR prefix
- **WHEN** a classified alert carries an address inside either entry
- **THEN** the bridge acknowledges it with `200` and `never-ban list` and makes
  no CrowdSec API call; an address outside the list is still processed

#### Scenario: Invalid never-ban entries are rejected

- **GIVEN** a malformed IP or CIDR in the never-ban configuration
- **WHEN** the bridge validates its configuration at startup
- **THEN** it returns a configuration error and does not start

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
SHALL release the claim. While a Local API call for an IP is in flight, another
matching delivery for that IP SHALL answer `503` with `Retry-After` (not `200`
`deduplicated`), so a failed first call cannot swallow the engine's retry. The
Local API call budget SHALL be shorter than the engine's five-second webhook
timeout.

#### Scenario: Duplicate alert does not create a second ban

- **GIVEN** a five-minute dedupe window
- **WHEN** two matching alerts for the same IP arrive within the window after
  the first decision completed
- **THEN** CrowdSec receives one alert and the second delivery is skipped

#### Scenario: A different IP is not suppressed

- **GIVEN** an IP already decided within the window
- **WHEN** a matching alert for another IP arrives
- **THEN** a new decision is created immediately

#### Scenario: In-flight delivery is retried safely

- **GIVEN** a Local API call for an IP is still running
- **WHEN** a retry for the same IP arrives
- **THEN** the bridge answers `503` with `Retry-After`; if the first call then
  fails, a later retry is accepted and creates the decision

### Requirement: Operationally safe defaults

Credentials and JWTs SHALL NOT be logged. Logs SHALL record no user agent or
path; they SHALL record only the decision fields needed to audit (IP, category,
type, duration, scenario). Configuration SHALL be read from
`AGENT_TRAP_CROWDSEC_*` environment variables with validation of URLs,
categories, confidence, duration, intervals, never-ban entries and the webhook
secret requirement; the local API call SHALL be bounded by a timeout. The binary
SHALL run standalone (`go build ./cmd/agent-trap-crowdsec`) and listen on
`127.0.0.1:8099` by default.

#### Scenario: Configuration errors are rejected at startup

- **GIVEN** missing machine credentials, a missing webhook secret outside
  dry-run, an invalid never-ban entry, an unknown category, or an invalid
  duration/boolean
- **WHEN** the bridge starts
- **THEN** it exits with a clear configuration error instead of accepting
  deliveries
