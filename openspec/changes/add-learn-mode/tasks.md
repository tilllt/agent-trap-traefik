# Tasks

- [x] Add `learn` and `learnTTL` to the middleware config and validate TTL.
- [x] Implement per-method/path observation, arming, ownership and TTL.
- [x] Keep learn-state lookup ahead of hold/escalation so held clients never
      get a decoy for a path the app owns.
- [x] Add unit tests for first-hit observation, app-owned path, method scope,
      TTL re-check and invalid TTL.
- [x] Update README and examples (`learn: false` default, `learnTTL: 24h`).
- [x] Run gofmt, go vet, race tests, openspec validate.
- [ ] Live check on the flip stack with a fresh path.
