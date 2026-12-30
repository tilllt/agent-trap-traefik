# Tasks

- [x] Add `learn`, `learnTTL` and `learnThreshold` to the middleware config and
      validate the values.
- [x] Implement per-method/path observation, repeated-miss arming, ownership and
      TTL.
- [x] Keep learn-state lookup ahead of hold/escalation so held clients never
      get a decoy for a path the app owns.
- [x] Add unit tests for repeated-hit observation, app-owned path, method
      scope, TTL re-check and invalid config.
- [x] Update README and examples (`learn: false` default, `learnTTL: 24h`).
- [x] Run gofmt, go vet, race tests, openspec validate.
- [x] Live check on the flip stack with a fresh path.
