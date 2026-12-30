# Design

## Architecture

```
Client → Traefik → [agenttrap middleware] → app service (next)
                          ├─ path matches effective regex → engine trap port
                          ├─ engine unreachable → plain 502 (never the app)
                          └─ held client (opt-in) → engine maze entry
```

The engine stays the single source of truth. The plugin embeds no decoy
catalogue; its only local content on failure is `502 Bad Gateway`.

## Decisions

- **Regex source.** `GET /api/trap-paths` on the engine's admin port returns
  `patterns`, a combined RE2-compatible regex, `caseInsensitive`, `count` and
  `mounts`. The plugin compiles `(?i)` + `regex` and refreshes it every
  `refreshInterval`. A configured `trapRegex` is the fallback for older engines
  or an unreachable admin port. The regex syntax is the intersection of JS,
  PCRE and RE2, so the same string works in nginx/Caddy snippets and Go.
- **Token.** The engine accepts an optional paths-only token
  (`AGENT_TRAP_PATHS_TOKEN`) for `GET /api/trap-paths`; the admin and hub tokens
  still work. The plugin sends `enginePathsToken` as a bearer token. Keeping the
  proxy credential read-only for one endpoint avoids leaking session records to
  the proxy config.
- **Startup retry.** No plugin goroutines: `ensureFresh()` uses a timestamp
  guard. If neither an effective regex nor a fallback exists, the interval is
  `retryInterval` (1s) instead of `refreshInterval`; the first request after the
  interval triggers a fetch. After the first success it switches to the refresh
  interval.
- **Timeouts.** `http.Client.Timeout` and the trap-path call context (default
  40s) cover the engine's intentional 1–4s (up to 24s) reply delay. The
  transport's `DialContext` and `TLSHandshakeTimeout` use `connectTimeout`
  (default 2s), so a dead or blackholed address fails fast without cutting
  delayed trap replies. `fetchPaths` uses its own `pathsTimeout` (default 2s):
  the admin API never delays replies, and `ensureFresh` runs that fetch inside a
  visitor request, so a hanging admin port must not hold normal traffic for 40s
  or repeat that wait every `retryInterval`.
- **Failure mode.** Any error building or sending the engine request returns
  plain `502` for a trap path. The application never receives trap paths, and
  the plugin never fabricates `.env`/`.git` content that could expose the trap.
- **Escalation.** Off by default (`escalateAfter: 0`). When on, wraps the
  ResponseWriter to observe 404s while preserving Flusher/Hijacker/Pusher/Unwrap,
  counts distinct paths per client within a window in a bounded table, and
  rewrites held clients' non-excluded, non-asset requests to the engine's maze
  entry.
- **Local plugin vs catalog.** Repository root has `.traefik.yml`, `go.mod`,
  and the `traefik-plugin` topic, so the catalog can index it once tagged. Local
  development uses `experimental.localPlugins` with the source in
  `./plugins-local/src/github.com/tilllt/agent-trap-traefik`.

## Alternatives considered

- **Static decoys in the plugin.** Rejected after review: AWS example keys and
  `DB_PASSWORD=***` give the trap away, and a second decoy catalogue duplicates
  the engine. A plain 502 is safer.
- **Administrative token for the proxy.** Rejected: it also opens sessions and
  captured data. A paths-only token is sufficient.
- **Short fixed engine timeout.** Rejected: the engine delays responses
  intentionally; a 2s default would route most trap traffic into the fallback.
- **Reading paths from Traefik's API.** Rejected: only router rules/services are
  exposed, not application routes, and mapping one middleware to its routers is
  ambiguous.
- **Goroutine-backed background refresh.** Rejected: plugin goroutines are
  limited by Yaegi v2 and outlive reconfiguration risks; request-triggered
  timestamp checks keep the plugin simple.

## Limits

- The middleware does not call the engine's `observe()` for real-route traffic,
  so canary reuse on real routes is only visible in agent-trap.
- The effective path set is per engine, not per host; one engine per app is the
  unit for different trap surfaces.
- Held clients are rewritten to one maze entry; the original path is not passed
  on.
