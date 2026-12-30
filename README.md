# agent-trap-traefik

**Quickstart:** [quickstart.md](quickstart.md) — run the full demo stack in a few minutes, or wire the middleware into an existing Traefik.

A Traefik v3 middleware plugin (Go, Yaegi v2) that puts an
[agent-trap](https://github.com/iam1980/agent-trap) engine in front of any
routed service.

- Requests whose path matches the engine's **effective** trap set are forwarded
  to the engine's trap port and the engine's response is returned; the
  application never sees them.
- Everything else passes through untouched.
- The effective trap regex is read from the engine's admin API
  (`GET /api/trap-paths`), so paths the engine's app probe (or `appRoutes`)
  removed are never trapped by the middleware either.
- If the engine is unreachable, trap paths get a plain `502 Bad Gateway`
  (no fabricated credentials, no embedded decoy content), and normal requests
  keep working.
- Optional client escalation (off by default): after a number of distinct 404
  responses within a window, that client is held and sees the engine's maze
  entry instead of the application.

Requires Traefik >= 3.8 (Yaegi v2, selected with `runtimeVersion: v2` in
`.traefik.yml`). Verified with Traefik 3.8.3 and agent-trap 0.6.7 plus the
`/api/trap-paths` addition. Without that endpoint, use the `trapRegex` fallback
(the regex from `agent-trap snippet traefik`).

## The collision question

Traefik does not know your application's routes: its API only exposes router
rules (`Host()`, `PathPrefix()`) and service URLs, not the route table the app
serves. The plugin therefore does **not** read paths from Traefik. Instead:

1. the engine checks its trap patterns against `appRoutes` at startup and
   refuses to start on an overlap;
2. with `AGENT_TRAP_APP_URL` (or `AGENT_TRAP_UPSTREAM`) the engine probes the
   app and drops every trap path the app answers with anything but 404/410,
   moving the maze mounts to `/_...` when the app owns `/admin` etc.;
3. the plugin reads exactly that effective set from `GET /api/trap-paths` and
   refreshes it every `refreshInterval`;
4. `excludePaths` in the middleware always win (defaults: ACME
   `/.well-known/acme-challenge/*` and `/healthz`).

For extra safety, enable `learn: true`: requests for a method/path that matches
the trap regex are passed to the application and their status is observed until
the path is classified. `learnThreshold` (default `2`) responses of
`404`/`410` mark the path as missing and arm it for later requests; a single
`404` is not enough. Every other status marks it app-owned and keeps passing it
through. Decisions are per-method, expire after `learnTTL` (default `24h`, then
re-learned), and are kept in a bounded in-memory map (4096 entries). This
covers newly added app routes and failed engine probes without restarting; it is
off by default so existing deployments keep their immediate-trap behaviour.

See `openspec/specs/traefik-middleware/spec.md` for the plugin's requirements.

## Configuration

```yaml
engineURL: http://agent-trap:8080 # trap port
engineAdminURL: http://agent-trap:9090 # admin port; reads the effective regex
enginePathsToken: <paths token> # AGENT_TRAP_PATHS_TOKEN on the engine
trapRegex: '...' # fallback, from `agent-trap snippet traefik`
excludePaths: ['/healthz'] # exact or "/prefix/*"
mazeEntry: /_admin # default: engine mount "admin"
engineTimeout: 40s # above the engine's 24s maximum intentional delay
connectTimeout: 2s # dead-engine detection (TCP connect/TLS handshake)
pathsTimeout: 2s # GET /api/trap-paths; admin API never delays on purpose
refreshInterval: 5m
retryInterval: 1s # retry while no trap regex is known yet
disableForwardedHeaders: false # use right-most X-Forwarded-For
escalateAfter: 0 # 0 = off
escalateWindow: 10m
holdFor: 30m
exemptCookies: ['session'] # never escalate these sessions
maxSessions: 10000
maxInFlight: 128
maxRequestBody: 1048576
learn: false # verify a trap-candidate path against the app before trapping it
learnTTL: 24h # re-learn app-owned/missing decisions after this long
learnThreshold: 2 # 404/410 responses required before arming a path
```

Notes:

- `enginePathsToken` should be the engine's **paths token**
  (`AGENT_TRAP_PATHS_TOKEN`): it may only read `GET /api/trap-paths`, not
  sessions or captured data. The engine's admin or hub token also works.
- Without `engineAdminURL` the middleware only knows `trapRegex`; copy it from
  the engine's `agent-trap snippet traefik` output and refresh it yourself when
  the engine's paths change.
- If the engine is down when Traefik starts and no `trapRegex` is configured,
  the middleware retries the path fetch every `retryInterval` on incoming
  requests until the first success, then switches to `refreshInterval`.
- `engineTimeout` must cover the engine's intentional reply delay (1–4s by
  default, up to 24s). `connectTimeout` bounds only connection setup, so a dead
  engine is detected in seconds without shortening the reply budget.
- `pathsTimeout` (default 2s) separately bounds the `/api/trap-paths` fetch. The
  admin API does not delay replies, so a hanging admin port cannot hold a
  visitor's request for `engineTimeout` (40s).
- The middleware is a proxy layer, not a substitute for the engine: the maze,
  canaries and classification all come from agent-trap.

## Traefik configuration

Static (once the Traefik plugin catalog has indexed this repository — a root
`.traefik.yml`, the `traefik-plugin` topic and a git tag are set; until then
use local mode below):

```yaml
experimental:
  plugins:
    agenttrap:
      moduleName: github.com/tilllt/agent-trap-traefik
      version: v0.2.3
```

Static (local development; clone this repository into
`./plugins-local/src/github.com/tilllt/agent-trap-traefik`):

```yaml
experimental:
  localPlugins:
    agenttrap:
      moduleName: github.com/tilllt/agent-trap-traefik
```

Dynamic (attach to every router of a service):

```yaml
http:
  middlewares:
    agenttrap:
      plugin:
        agenttrap:
          engineURL: http://agent-trap:8080
          engineAdminURL: http://agent-trap:9090
          enginePathsToken: <token>
          escalateAfter: 0

  routers:
    app:
      rule: Host(`app.example`)
      service: app
      middlewares: [agenttrap]
```

The same middleware can be attached to many routers or set as an entryPoint
default middleware. It is also the middleware equivalent of the zero-code
router snippet from `agent-trap snippet traefik`, which remains the better
choice if only path decoys are wanted and no state is needed.

## Engine setup

Give the engine the real app URL so its probe can drop colliding paths, and give
the proxy its own token:

```yaml
agent-trap:
  environment:
    AGENT_TRAP_APP_URL: http://app:3000
    AGENT_TRAP_PATHS_TOKEN: <token for GET /api/trap-paths only>
    AGENT_TRAP_ADMIN_TOKEN: <token for the dashboard and admin API>
    AGENT_TRAP_SECRET: <secret>
  # volumes: agent-trap-data:/data
```

`GET /api/trap-paths` is part of agent-trap's admin API (PR
[#2](https://github.com/iam1980/agent-trap/pull/2) or a later release). With an
older engine, configure `trapRegex` instead of `engineAdminURL`.

One engine can serve many hosts; its effective path set is global. If two apps
need different trap path sets (different real routes), run one engine per app
and point each middleware at its engine.

## CrowdSec trigger (optional)

agent-trap classifies sessions (`ai-agent`, `scanner`, `human`, `crawler`). A
small companion binary, `agent-trap-crowdsec`, receives the engine's signed
webhook alerts and creates a CrowdSec decision for classified AI-agent
sessions, so existing CrowdSec bouncers (Traefik, firewall) enforce it.

```
agent-trap engine --classified webhook--> agent-trap-crowdsec --POST /v1/alerts--> CrowdSec LAPI --> bouncers
```

Setup on the CrowdSec host — create a machine that may push decisions (keep
the generated file private):

```bash
sudo cscli machines add agent-trap-bridge --auto -f /etc/crowdsec/agent-trap-bridge.yaml
```

Use `url`, `login` and `password` from that file in the bridge environment. A
CrowdSec bouncer must already consume LAPI decisions.

Build/run the bridge (Go 1.22, no dependencies):

```bash
go build -o agent-trap-crowdsec ./cmd/agent-trap-crowdsec
docker build -f Dockerfile.crowdsec-bridge -t agent-trap-crowdsec .
```

| Environment variable                            | Default                 | Meaning                                                                 |
| ----------------------------------------------- | ----------------------- | ----------------------------------------------------------------------- |
| `AGENT_TRAP_CROWDSEC_LISTEN`                    | `127.0.0.1:8099`        | Listen address for `POST /hook` and `GET /healthz`                      |
| `AGENT_TRAP_CROWDSEC_LAPI_URL`                  | `http://127.0.0.1:8080` | CrowdSec Local API                                                      |
| `AGENT_TRAP_CROWDSEC_MACHINE_ID`                | required                | CrowdSec machine login                                                  |
| `AGENT_TRAP_CROWDSEC_PASSWORD`                  | required                | CrowdSec machine password                                               |
| `AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET`            | empty                   | Verify `X-Agent-Trap-Signature` (must match the engine's webhook secret); **required** unless `AGENT_TRAP_CROWDSEC_DRY_RUN=true` |
| `AGENT_TRAP_CROWDSEC_NEVER_BAN`                 | empty                   | CSV of IPs/CIDRs that must never receive a decision (e.g. CDN/proxy egress ranges, own monitors) |
| `AGENT_TRAP_CROWDSEC_CATEGORIES`                | `ai-agent`              | CSV of triggering categories (e.g. `ai-agent,scanner`)                  |
| `AGENT_TRAP_CROWDSEC_MIN_CONFIDENCE`            | `medium`                | `low`, `medium` or `high`                                               |
| `AGENT_TRAP_CROWDSEC_TYPE`                      | `ban`                   | CrowdSec decision type (`ban`, `captcha`, ...)                          |
| `AGENT_TRAP_CROWDSEC_DURATION`                  | `4h`                    | Decision duration                                                        |
| `AGENT_TRAP_CROWDSEC_DEDUPE`                    | `5m`                    | Suppress repeated decisions per IP for this window                      |
| `AGENT_TRAP_CROWDSEC_DRY_RUN`                   | `false`                 | Log would-be decisions without calling the Local API                    |
| `AGENT_TRAP_CROWDSEC_ALLOW_PRIVATE_IPS`         | `false`                 | Allow loopback/private source IPs (only for local tests)               |

On the engine side, point a webhook sink at the bridge. The file config (in
agent-trap) applies the filter before sending:

```yaml
server:
  sinks:
    - type: webhook
      url: http://agent-trap-crowdsec:8099/hook
      secret: <same secret as AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET>
      rules: [classified]
      categories: [ai-agent]
```

Or with engine environment variables
(`AGENT_TRAP_WEBHOOK_URL=http://agent-trap-crowdsec:8099/hook` and
`AGENT_TRAP_WEBHOOK_SECRET=...`); the env webhook sends all alert events and the
bridge ignores the non-matching ones. Start the bridge with
`AGENT_TRAP_CROWDSEC_DRY_RUN=1` first and check its log.

Example compose service (no public port; LAPI stays private):

```yaml
services:
  agent-trap-crowdsec:
    build:
      context: .
      dockerfile: Dockerfile.crowdsec-bridge
    restart: unless-stopped
    environment:
      AGENT_TRAP_CROWDSEC_LAPI_URL: http://crowdsec:8080
      AGENT_TRAP_CROWDSEC_LISTEN: 0.0.0.0:8099
      AGENT_TRAP_CROWDSEC_MACHINE_ID: agent-trap-bridge
      AGENT_TRAP_CROWDSEC_PASSWORD: <from cscli machines add>
      AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET: <random secret>
      AGENT_TRAP_CROWDSEC_CATEGORIES: ai-agent
      AGENT_TRAP_CROWDSEC_DRY_RUN: "true"
```

Only events with `type: alert`, `alert.rule: classified`, a configured
category and confidence ≥ minimum trigger. The bridge posts a CrowdSec alert
with decision origin `agent-trap`, scenario `agent-trap/<category>`, scope `Ip`,
and the configured type/duration. In `cscli decisions list` this appears as
`Source: agent-trap`, `Reason: agent-trap/ai-agent`, `Action: ban`. Private and
loopback IPs are ignored by default; repeated alerts for one IP within the
dedupe window are skipped; a Local API failure returns `502` and releases the
dedupe slot so the next delivery can retry. A retry that arrives while the
first Local API call for that IP is still running receives `503` with
`Retry-After` (not `200 deduplicated`), and the Local API call budget is 4s,
below the engine's 5s webhook timeout, so a failed first call cannot swallow a
retry.

The webhook secret is mandatory unless dry-run is on: without it, anyone who
can reach `/hook` could get arbitrary public IPs banned. The bridge rejects the
configuration at startup when the secret is missing outside dry-run.

### Ban cost and keeping trap paths reachable

A ban ends the agent's session. If the bouncer also covers the trap paths, the
agent stops spending tokens on decoys and its 403/connection failure tells it
that it was caught. That is the right trade-off when the goal is to stop the
agent. If the goal is deception-first (keep the agent busy on fake paths),
keep trap paths reachable:

- With a Traefik-level CrowdSec bouncer middleware, attach it to the app router
  **after** `agenttrap` in the middleware chain:
  `middlewares: [agenttrap, crowdsec-bouncer]`. On a trap path (and for a held
  client's maze requests) `agenttrap` answers directly and does not call the
  next middleware, so those requests never reach the bouncer; normal app
  requests continue through it and are blocked. Do not place the bouncer in an
  entryPoint default chain ahead of router middlewares, or configure equivalent
  path exclusions there.
- A host firewall bouncer (iptables/nftables) blocks by IP/port before Traefik
  and cannot distinguish trap paths. It therefore blocks trap traffic too; use
  a middleware-level bouncer if trap paths must stay reachable.
- Regardless of bouncer placement, list known proxy/CDN egress ranges and your
  own infrastructure in `AGENT_TRAP_CROWDSEC_NEVER_BAN` (for example
  `AGENT_TRAP_CROWDSEC_NEVER_BAN=203.0.113.10,198.51.100.0/24`). If Traefik is
  behind a CDN or misconfigured proxy, the engine may see the proxy's address
  as the client; without a never-ban list, a decision would hit real visitors
  behind that proxy.

Notes:

- The trigger fires when the engine classifies a session (medium+ confidence),
  not on the first probe; a single `/.env` request is usually not enough.
  `agent-trap simulate --as agent` yields a high-confidence `ai-agent`
  classification for testing.
- Verified with CrowdSec 1.8.3: a signed classified alert from a real
  agent-trap engine produced `Source agent-trap / Reason agent-trap/ai-agent /
  ban` in `cscli decisions list`.
- The bridge only creates decisions; a CrowdSec bouncer must consume them.

## Full stack example (`compose.yml`)

The repository root contains a runnable demo stack with all four parts:

```
client -> Traefik (agenttrap middleware) -> origin app
              | trap paths
              v
         agent-trap engine --signed webhook--> agent-trap-crowdsec --> CrowdSec LAPI
              |                                                               |
              +----------- probe app (origin) --------------------------------+
                                          cscli decisions list
```

Start it from the repository root (Docker with Compose v2):

```bash
cp examples/stack/.env.example .env   # replace every change-me value
docker compose up -d --build
curl -i http://127.0.0.1:18080/          # 200 ORIGIN HOME
curl -i http://127.0.0.1:18080/.env      # 200 agent-trap decoy (delayed)
curl -i http://127.0.0.1:18080/admin     # 200 ORIGIN ADMIN (real route kept)
curl -i http://127.0.0.1:18080/nope      # 404 from the origin
docker compose exec crowdsec cscli decisions list
```

Trigger the full chain with the engine's simulated AI agent:

```bash
TOKEN=$(grep '^AGENT_TRAP_ADMIN_TOKEN=' .env | cut -d= -f2-)
docker compose run --rm --no-deps --entrypoint /nodejs/bin/node agent-trap \
  /app/agent-trap.mjs simulate http://traefik --as agent \
  --admin-url http://agent-trap:9090 --token "$TOKEN"
docker compose exec crowdsec cscli decisions list
```

The last command shows `Source agent-trap`, `Reason agent-trap/ai-agent`,
`Action ban` for the simulated session (a private Docker client IP).

What runs:

| Service | Image / build | Role |
| --- | --- | --- |
| `traefik` | `traefik:v3.8.3` | Reverse proxy; loads this repository as a local plugin (`trap.go`, `.traefik.yml`, `go.mod` mounted read-only) and routes the app with `agenttrap@docker`. Host port `127.0.0.1:18080` by default. |
| `origin` | `python:3.12-alpine` | Stand-in app (`examples/origin.py`): `/`, `/admin`, `/healthz`, `/api/orders`; everything else 404. |
| `agent-trap` | `ghcr.io/iam1980/agent-trap:0.6.8` | Engine with `/api/trap-paths`; probes `origin`, moves its maze away from `/admin`, sends the signed webhook. Admin dashboard on `127.0.0.1:19090` (`AGENT_TRAP_ADMIN_TOKEN`). |
| `agent-trap-crowdsec` | built from `Dockerfile.crowdsec-bridge` | Verifies the webhook and creates the CrowdSec decision. |
| `crowdsec` | `crowdsecurity/crowdsec:v1.8.3` | LAPI only (`DISABLE_AGENT=true`, `DISABLE_ONLINE_API=true`); registers machine `agent-trap-bridge` with `CROWDSEC_AGENT_PASSWORD` on startup. |

Notes:

- The local plugin mount makes the example work from a checkout even before
  the Traefik plugin catalog indexes this repo; switch `examples/stack/traefik.yml`
  to `experimental.plugins` (remote mode) when using a tagged release from the
  catalog.
- The demo sets `AGENT_TRAP_CROWDSEC_ALLOW_PRIVATE_IPS=true` because local
  clients are Docker/RFC1918 addresses; set it to `false` for a public
  deployment.
- Default bindings stay on loopback (`STACK_BIND_IP=127.0.0.1`). Set
  `STACK_BIND_IP=0.0.0.0` or put your own TLS proxy in front when exposing it.
- No CrowdSec bouncer is included: the stack demonstrates decision creation
  (`cscli decisions list`). Attach a CrowdSec bouncer (Traefik plugin or
  firewall) to enforce the bans. Data lives in the named volumes
  `agent-trap-data`, `crowdsec-db`, `crowdsec-config`.
- `docker compose down -v` removes the demo data and decisions.

## Local test

`examples/` contains the setup used for the end-to-end verification (origin
app, real engine, Traefik with the local plugin). Start an origin on
`127.0.0.1:18081`, the engine on trap `18080` / admin `19090` with
`AGENT_TRAP_APP_URL=http://127.0.0.1:18081`, copy `go.mod`, `.traefik.yml` and
`trap.go` to `plugins-local/src/github.com/tilllt/agent-trap-traefik`, and run
`traefik --configfile=examples/traefik.yml` from the repository root. Verified
results (engine delay set to 1.5–2.5 s):

| Request (Traefik :18000)                 | Answer                                                                                     |
| ---------------------------------------- | ------------------------------------------------------------------------------------------ |
| `/`                                      | origin home                                                                                |
| `/admin`                                 | origin admin — the engine probed the app, left `/admin` to it, moved the maze to `/_admin` |
| `/healthz`                               | origin health (middleware exclude)                                                         |
| `/.well-known/acme-challenge/t`          | origin 404 (middleware exclude)                                                            |
| `/.env`, `/wp-login.php`, `/.git/config` | engine decoy; origin log unchanged                                                         |
| after stopping the engine: `/.env`       | plain `502 Bad Gateway` from the middleware                                                |
| after stopping the engine: `/`           | origin home                                                                                |

Escalation (`escalateAfter: 3`, entry point `:18001`): three distinct 404 paths
from one client are answered by the origin, the fourth request is rewritten to
the engine's `/_admin` maze entry; `/api/orders` in `excludePaths` still reaches
the origin.

Delayed engine replies: with the engine's delay at 1.5–2.5 s, `/.env` was
answered by the engine in about 2 s instead of hitting the fallback (the old
2 s timeout would have cut it off). Engine started after Traefik: with the
engine down at startup and no `trapRegex`, requests passed to the origin until
the engine came up; the first request after the 1 s retry interval fetched the
regex and trapped `/.env`.

## Tests

```bash
go vet ./...
go test -race ./...
```

This runs both the middleware tests and the CrowdSec bridge tests (against a
fake Local API server).

## Limitations

- Yaegi plugin code runs inside the Traefik process; keep the module pinned and
  audit changes. Yaegi v2 adds guardrails but is not a sandbox.
- The middleware does not call the engine's `observe()` for real-route traffic,
  so canary reuse on real routes is only visible in agent-trap itself (or its
  SIEM exports).
- Held clients are rewritten to one maze entry path; the original path is not
  passed on to the engine.
- Traefik's plugin catalog polls GitHub about once a day; until this repository
  is indexed, install it in local mode (sources under `plugins-local/`).

License: Apache-2.0.
