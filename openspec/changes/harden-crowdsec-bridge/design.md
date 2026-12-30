# Design: harden CrowdSec bridge

## Webhook secret

`Config.Validate` rejects an empty secret unless `DryRun` is true. This makes
the safe configuration the only working non-dry-run configuration. Dry-run
remains useful for first-time setup without the secret because it cannot create
decisions; `New` logs a warning that signature verification is skipped.

## Never-ban list

`AGENT_TRAP_CROWDSEC_NEVER_BAN` is parsed as a comma-separated list of single
addresses and CIDR prefixes. Single addresses become host prefixes; addresses
are unmapped (`::ffff:a.b.c.d` → IPv4) before matching, matching the client-IP
normalization already used for private-IP checks. Matching happens before the
private-IP check so an entry is always honored when private IPs are allowed.
Validation parses the list at startup; bad entries fail startup rather than
silently not matching.

## Retry-safe dedupe

The bridge tracks per-IP state with two fields: `inFlight` and `decidedAt`.
`claim` marks an IP in-flight before calling the Local API and returns:

- `claimBusy` when another call for the same IP is in flight → `503` +
  `Retry-After: 1`, so the engine retries later;
- `claimDeduplicated` only when a previously completed decision is inside the
  dedupe window → `200` + `skipped: deduplicated`;
- `claimClaimed` otherwise.

Success (or dry-run logging) calls `commit`, which clears `inFlight` and sets
`decidedAt`. Failure calls `release`, removing the entry so the next delivery
can retry. With dedupe disabled, in-flight protection still applies; completed
entries are cleaned up without suppressing later deliveries.

The Local API context budget is 4s, below the engine's 5s webhook timeout.
Even in the worst case the bridge answers before the engine's first attempt
times out, and a retry that overlaps an in-flight call receives `503`.

## Keeping trap paths reachable

`agenttrap` answers a trap path (or a held client's maze request) and returns
without calling `next`. In Traefik a middleware chain runs in listed order, so
`[agenttrap, crowdsec-bouncer]` lets normal app requests reach the bouncer
while trap paths bypass it. A host firewall bouncer runs before Traefik and
cannot distinguish paths, so the README documents that trade-off instead of
suggesting an impossible firewall exception.
