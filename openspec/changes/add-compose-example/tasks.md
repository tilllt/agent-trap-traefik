# Tasks: full-stack compose example

- [x] 1.1 Add root `compose.yml` with `traefik`, `origin`, `agent-trap`,
  `agent-trap-crowdsec`, `crowdsec`, named volumes, healthchecks and
  loopback-default host ports.
- [x] 1.2 Add `examples/stack/traefik.yml` (Docker provider, local plugin) and
  `examples/stack/.env.example`.
- [x] 1.3 Make `examples/origin.py` host/port configurable (`ORIGIN_HOST`,
  `ORIGIN_PORT`) with previous defaults.
- [x] 1.4 Ignore `.env` in git.
- [x] 1.5 Verify on flip: compose up, origin/trap routing, `simulate --as agent`
  classification, CrowdSec decision present; clean up test stack and volumes.
- [x] 1.6 Document the stack in README.
