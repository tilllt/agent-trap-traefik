# Design

## Architecture

```
Client → Traefik (agenttrap middleware) → agent-trap engine
                                            │ classifies session
                                            │ alert rule "classified" (category, confidence, tool)
                                            ▼
                                  webhook sink (HMAC-SHA256)
                                            │ POST /hook
                                            ▼
                                  agent-trap-crowdsec bridge
                                    ├─ verifies signature / filters category
                                    ├─ per-IP dedupe window
                                    └─ machine login → POST /v1/alerts (decision)
                                            │
                                            ▼
                                  CrowdSec LAPI → existing bouncers (Traefik, firewall, ...)
```

The middleware needs no change: the engine is the only component that knows
whether a visitor is an AI agent, a vulnerability scanner, a crawler or a
person. The bridge consumes the engine's existing `alert` webhook stream and
turns a `classified` event into a decision.

## Decisions

- **Separate bridge instead of plugin code.** Yaegi runs the middleware inside
  Traefik with no goroutines/unsafe and only the plugin's request context; it
  does not see classification or CrowdSec machine credentials. The engine's
  webhook sink already carries category, confidence, tool and IP. A small
  standalone Go binary keeps credentials out of Traefik dynamic config and works
  with any deployment (Traefik, Node, Next.js, Docker).
- **Decision via `POST /v1/alerts`.** CrowdSec's LAPI creates decisions by
  accepting an alert from an authenticated machine (the same path
  `cscli decisions add` uses). The payload mirrors `cscli`'s alert with one
  decision: origin `agent-trap`, scenario `agent-trap/<category>`, scope `Ip`,
  type from config (default `ban`), duration from config (default `4h`).
  Verified against CrowdSec 1.8.3: the decision appears in
  `cscli decisions list` with Source `agent-trap` and Reason
  `agent-trap/ai-agent`.
- **Trigger signal.** Only `type=alert`, `alert.rule=classified`, category in
  `categories` (default `ai-agent`), confidence ≥ `minMedium`. Engine emits
  `classified` once per category at medium+ confidence; the bridge ignores
  `first-touch`, `high-score`, crawler/human categories and unclassified
  traffic so CrowdSec bans stay high-signal. `scanner` can be added explicitly.
- **Auth and token cache.** `POST /v1/watchers/login` with machine ID/password;
  cache JWT until 30s before `expire`; invalidate and retry once on `401`.
  Password and token never appear in logs.
- **Dedupe and failure handling.** Per-IP claim in a bounded map for
  `dedupeWindow` (default 5m); a failed LAPI call releases the claim and returns
  `502` (engine's webhook sink can retry). Dry-run logs the decision and skips
  LAPI entirely.
- **Safety.** Webhook HMAC verification optional but recommended
  (`X-Agent-Trap-Signature` exactly as emitted by agent-trap's webhook sink);
  private/loopback/link-local/multicast IPs are ignored by default so public
  traffic cannot be banned by a forged or internal session; 1 MiB body limit;
  LAPI calls have a 5s HTTP timeout and are detached from webhook client
  disconnects.

## Alternatives considered

- **Trigger on first trap hit.** Rejected: every internet scanner and
  misconfigured bot hits `/.env`; banning on first touch would flood decisions.
  Engine's classification is the intended AI signal.
- **CrowdSec log parsing of the middleware/engine logs.** Rejected: requires
  custom parser/scenario in CrowdSec and couples log formats; LAPI decision is
  direct and observable in `cscli decisions list`.
- **Engine-side CrowdSec sink.** Possible future upstream contribution; kept
  out of the engine now so the middleware repo stays self-contained and the
  maintainer's minimal-PR preference is respected.

## Limits

- Decision latency equals the time the engine needs to classify the session
  with medium confidence; a single probe may not be enough evidence.
- A CrowdSec remediation component (bouncer) must consume LAPI decisions for
  enforcement; the bridge only creates decisions.
- Webhook delivery is at-most-once from the engine; bridge dedupe suppresses
  repeats, and a lost delivery is not replayed by the bridge.
