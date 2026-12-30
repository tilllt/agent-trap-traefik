# Add full-stack compose example

## Why

Operators asked for one runnable stack that shows agent-trap behind its
Traefik middleware together with CrowdSec. Until now the repository documented
each piece separately (local Traefik E2E, CrowdSec bridge), so wiring the
engine, middleware, bridge and CrowdSec LAPI was left as an exercise.

## What Changes

- Adds root `compose.yml`: Traefik 3.8.3 (middleware as local plugin), origin
  demo app, `ghcr.io/iam1980/agent-trap:0.6.8`, `agent-trap-crowdsec` built from
  this repo, and CrowdSec 1.8.3 LAPI-only with auto-registered machine
  `agent-trap-bridge`.
- Adds `examples/stack/traefik.yml` (Docker provider + local plugin),
  `examples/stack/.env.example` (required secrets and optional knobs), and
  makes `examples/origin.py` bind host/port configurable via `ORIGIN_HOST` /
  `ORIGIN_PORT` (defaults unchanged).
- Documents quick start, the simulated AI-agent verification, loopback bindings
  and the private-IP allowance for local demos in the README.

## Specs-Delta

None: this is a deployment example over the existing `traefik-middleware` and
`crowdsec-trigger` requirements; no new runtime behavior is specified.

## Verification

Ran the compose stack on flip: origin routes pass through, `/.env` is answered
by the engine, `agent-trap simulate --as agent` classified `ai-agent` (high
confidence) through Traefik, and CrowdSec listed the `agent-trap` decision.
