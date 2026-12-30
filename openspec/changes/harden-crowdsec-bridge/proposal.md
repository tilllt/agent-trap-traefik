# Harden CrowdSec bridge after maintainer review

## Why

The maintainer reviewed the optional CrowdSec bridge and raised four issues:
a ban may end the deception session and reveal that the agent was caught; a
misconfigured proxy can make CDN addresses look like clients; an unsigned
webhook endpoint lets anyone ban public IPs; and the bridge's 15s Local API
budget outlives the engine's 5s webhook timeout, so a retry can be answered
`200 deduplicated` while the first call is still running and then be lost if
that call fails.

## What Changes

- Require `AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET` unless `DRY_RUN=true`; empty
  secrets are only accepted in dry-run (signature check skipped with a warning).
- Add `AGENT_TRAP_CROWDSEC_NEVER_BAN`: CSV of IP addresses and CIDR prefixes
  that are acknowledged without creating a decision (invalid entries fail
  startup validation).
- Keep the Local API call budget at 4s (below the engine's 5s webhook timeout)
  and answer `503` with `Retry-After` while a call for that IP is in flight
  instead of `200 deduplicated`; a completed decision starts the dedupe window,
  a failed call releases the claim.
- Document the cost of a ban and how to keep trap paths reachable (middleware
  order `[agenttrap, crowdsec-bouncer]`; host firewall bouncers block trap paths
  too) and the never-ban list in the README; pass the new env var through the
  compose example.
- Tests for secret validation, never-ban matching/validation, in-flight 503
  retry behavior, and the LAPI budget bound.

## Specs-Delta

- MODIFIED `specs/crowdsec-trigger/spec.md`: signed webhook intake, trigger
  condition with never-ban list, decision creation/retry, dedupe with in-flight
  behavior, operational defaults.

## Verification

`go test -race ./...`, `go vet ./...`, `openspec validate`, and a compose
config check; the existing end-to-end demo stack is re-run with the new bridge.
