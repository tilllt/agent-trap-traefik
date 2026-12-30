# agent-trap-traefik

## Purpose

Standalone Traefik middleware plugin for agent-trap engines: hands probe
traffic on the engine's effective trap paths to the engine and leaves the
application alone.

## Capability index

- `specs/traefik-middleware/spec.md` — middleware requirements (handover,
  pass-through, excludes, effective paths, timeouts, fallback, escalation,
  validation).
- `specs/crowdsec-trigger/spec.md` — CrowdSec bridge requirements (signed
  webhook intake, classified-session filtering, Local API decision creation,
  dedupe, safety).

## External systems

- agent-trap engine: trap port (default `8080`) and admin port (default `9090`)
  with `GET /api/trap-paths` and `AGENT_TRAP_PATHS_TOKEN`.
- Traefik >= 3.8 with Yaegi v2 plugins.

## Conventions

- Specs and change proposals in English.
- Go standard library only; no vendored dependencies.
- Tests: `go vet ./...` and `go test -race ./...`.
- OpenSpec live spec and change are archived by hand when the CLI would refuse
  to apply ADDED deltas on already-delivered specs.
