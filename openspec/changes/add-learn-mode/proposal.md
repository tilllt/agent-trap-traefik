# Learn application paths before trapping

## Why

The middleware only knows the engine's effective trap regex. If that regex still
contains a path the routed application actually serves (for example after an app
deploy, a failed engine probe, or the conservative shared-site profile), the
middleware would answer with a decoy before the application sees the request.
A wrong guess looks like a broken app to users and silently cuts off real
routes.

## What Changes

- Add an opt-in `learn` mode. While enabled, requests for a matching path are
  sent to the application and their response status is observed:
  `learnThreshold` (default `2`) responses of `404`/`410` mark the path as
  missing and arm trapping for subsequent requests; a single `404` does not arm
  it. Every other status marks the path as application-owned and keeps passing
  it through.
- Learning is per method and path, so a GET-only probe cannot arm a path that
  the application serves for POST.
- Learned decisions expire after `learnTTL` (default `24h`) and are re-learned
  on the next request, so a newly added app route is picked up without a
  restart.
- The learned-state map is bounded and lazy-expired; no background goroutine is
  added.
- `learn` defaults to off, preserving the existing immediate-trap behaviour.
- Document the option, tests for missing vs app-owned paths, method scope, TTL
  expiry and invalid TTL validation.
- No CVE fingerprinting or CVE-specific decoys are part of this change.

## Specs-Delta

- ADDED `specs/traefik-middleware/spec.md`: learn-before-trap behaviour and
  per-path TTL.

## Verification

`go test -race -count=1 ./...`, `go vet ./...`, `openspec validate
add-learn-mode`, and a live check on the flip stack with a fresh path.
