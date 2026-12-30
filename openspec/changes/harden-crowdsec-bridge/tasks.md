# Tasks: harden CrowdSec bridge

- [x] 1.1 Require webhook secret in `Config.Validate` unless dry-run; warn in
  dry-run when no secret is configured; test both paths.
- [x] 1.2 Add `NeverBan` config/env (`AGENT_TRAP_CROWDSEC_NEVER_BAN`), parse
  IPs/CIDRs, reject invalid entries, skip matching addresses without an API
  call; tests for CIDR, single IP, IPv6, mapped IPv4, invalid CIDR.
- [x] 1.3 Make dedupe in-flight aware: `503` + `Retry-After` while a Local API
  call runs, commit only after success, release on failure; test concurrent
  delivery and retry after a failed first call.
- [x] 1.4 Bound Local API call budget at 4s (below engine 5s webhook timeout)
  and add a test asserting the bound.
- [x] 1.5 Update README (ban cost, middleware ordering for reachable trap
  paths, never-ban list, required webhook secret, in-flight behavior), compose
  env passthrough, `.env.example`, and the live spec.
- [x] 1.6 Run gofmt/vet/race tests, openspec validation, compose validation,
  and re-run the compose end-to-end stack.
