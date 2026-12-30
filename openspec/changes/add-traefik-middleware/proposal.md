# Add the Traefik middleware plugin

## Why

Operators who front agent-trap with Traefik can already generate a
high-priority router snippet for the trap paths. That handles known paths but
requires one generated router per host and cannot make stateful decisions
(holding a client that keeps probing unknown paths, or answering a probe while
the engine is unreachable). A thin Yaegi-v2 middleware can attach to any
service's router chain and proxy trap paths to the engine.

Collision safety must come from the engine, not from a second path list in the
plugin: Traefik's API only exposes router rules and service URLs, not the
application's routes. The plugin therefore reads the engine's effective trap
pattern regex from `GET /api/trap-paths` (after `appRoutes` checks and the app
probe removed paths the app serves) and matches exactly that set.

## What Changes

- Adds the standalone Traefik middleware module (`github.com/tilllt/agent-trap-traefik`,
  Yaegi v2, Go standard library only) with trap-path handover, pass-through,
  excludes, engine-driven regex refresh and an opt-in escalation hold.
- Uses the engine's paths-only token (`enginePathsToken`, from
  `AGENT_TRAP_PATHS_TOKEN` on agent-trap) so the proxy credential cannot read
  sessions or captured data.
- Default engine timeout is 40s (above the engine's 24s maximum intentional
  delay), with a separate 2s connect timeout for dead-engine detection.
- While no regex is known yet, the fetch retries every second on incoming
  requests until the first success, then follows `refreshInterval`.
- When the engine cannot answer, trap paths get a plain `502 Bad Gateway`; no
  fabricated decoy content is embedded in the plugin.

## Specs-Delta

- ADDED `specs/traefik-middleware/spec.md`: all middleware requirements.

## Archivierungs-Hinweis

Live spec and change land together. The live spec already carries the delivered
state; archive by hand (move this change to `openspec/changes/archive/`) rather
than letting the CLI re-apply the ADDED delta on top of identical live specs.
