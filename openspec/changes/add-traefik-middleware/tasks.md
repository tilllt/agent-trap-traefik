# Tasks: Traefik middleware

## 1. Middleware

- [x] 1.1 Go module `github.com/tilllt/agent-trap-traefik`, root `.traefik.yml`
  (type middleware, `runtimeVersion: v2`, `testData`), `CreateConfig`/`New`
  validation.
- [x] 1.2 Effective-regex fetch from `GET /api/trap-paths` with
  `enginePathsToken`; refresh interval; fallback `trapRegex`; startup retry
  every `retryInterval` until the first success.
- [x] 1.3 Trap-path proxy to `engineURL` preserving method/path/query/body/host,
  forwarding client IP, dropping hop-by-hop/fingerprint headers, copying
  status/headers/body; never calling `next` for trap paths.
- [x] 1.4 Plain `502 Bad Gateway` fallback when the engine cannot answer; no
  fabricated decoy content; fail-open for non-trap requests.
- [x] 1.5 Defaults: `engineTimeout` 40s, `connectTimeout` 2s, `pathsTimeout` 2s
  (separate short `/api/trap-paths` fetch timeout), `retryInterval` 1s;
  dialer/TLS handshake use the connect timeout.
- [x] 1.6 Excludes (ACME, `/healthz`, configured), OPTIONS bypass, exempt
  cookies.
- [x] 1.7 Opt-in escalation with bounded client table, distinct-404 window,
  hold duration, maze-entry rewrite, ResponseWriter wrapper preserving
  Flusher/Hijacker/Pusher/Unwrap.
- [x] 1.8 Go tests: proxy, pass-through, excludes, fallback 502, refresh, token,
  retry until first success, defaults, escalation on/off, exempt cookie, state
  cap, validation, flusher preservation; `go test -race` green.

## 2. Documentation and example

- [x] 2.1 README with configuration, engine setup (`AGENT_TRAP_PATHS_TOKEN`),
  collision explanation, local/catalog install and limitations.
- [x] 2.2 `examples/` configs (Traefik static/dynamic, origin app) for the
  local end-to-end test.

## 3. End-to-end verification (Traefik 3.8.3 + agent-trap engine)

- [x] 3.1 Run real Traefik with local plugin, real engine (with
  `AGENT_TRAP_APP_URL` probing) and origin app; verify `/` and `/admin` stay on
  the origin, trap paths hit the engine, excludes pass through.
- [x] 3.2 Verify delayed engine replies are returned (engine delay above the
  old 2s timeout) and engine-down trap paths return plain 502 while normal
  requests still reach the origin.
- [x] 3.3 Verify escalation (3 distinct 404s then maze entry; excluded path
  still reaches origin).
- [x] 3.4 Record command output in the repository issue/README; no claim
  without evidence.
