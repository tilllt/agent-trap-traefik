# Add CrowdSec trigger bridge

## Why

agent-trap already classifies sessions (`ai-agent`, `scanner`, `human`,
`crawler`) with explainable evidence and emits a `classified` alert event on
its webhook sink. Operators running CrowdSec have remediation bouncers in place
(Traefik middleware, firewall, nftables). Turning a classified AI-agent session
into a CrowdSec decision lets existing enforcement ban that address without
adding another scanner or copying detection logic.

## What Changes

- Adds the standalone `agent-trap-crowdsec` command: receives signed agent-trap
  webhook alerts on `POST /hook`, filters for `classified` alerts of configured
  categories (default `ai-agent`), and creates a CrowdSec decision through
  `POST /v1/alerts` using machine credentials from `POST /v1/watchers/login`.
- Triggers a CrowdSec decision with origin `agent-trap`, scenario
  `agent-trap/<category>`, configurable type (`ban`) and duration (`4h`).
- Includes token caching/refresh, per-IP dedupe window, private-IP protection
  (ignored unless allowed), dry-run mode, and webhook HMAC signature
  verification.
- Adds documentation, tests against a mock LAPI, and an end-to-end verification
  against CrowdSec 1.8.3 and agent-trap's `simulate --as agent` classification.
- The Traefik middleware itself is unchanged for this feature; it continues to
  serve trap paths, while the engine's classification drives the CrowdSec
  decision.

## Specs-Delta

- ADDED `specs/crowdsec-trigger/spec.md`: bridge intake, trigger conditions,
  Local API decision creation, dedupe, and operational defaults.

## Archivierungs-Hinweis

Live spec and change land together. Archive by hand (move this change to
`openspec/changes/archive/`) because the ADDED delta matches the live spec.
