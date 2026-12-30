# Traefik middleware

## Purpose

Let any Traefik-routed service answer scanner and AI-agent probes with an
agent-trap engine without per-host router snippets. The plugin proxies matching
requests to the engine, keeps non-matching traffic untouched, never shadows a
real application route, and degrades safely when the engine is unreachable.

## Requirements

### Requirement: Trap paths are handed to the engine without origin contact

When a request path matches the effective trap pattern set, the middleware SHALL
forward the request to the configured agent-trap engine and return the engine's
response unchanged in status, headers and body. The request SHALL NOT be passed
to the next handler, so the real application never receives trap-path probes.

#### Scenario: `.env` probe is answered by the engine

- **GIVEN** Traefik with the middleware attached and a reachable engine
- **WHEN** a client requests `GET /.env`
- **THEN** the client receives the engine's response and the application handler
  is not called

#### Scenario: Request context survives the handover

- **GIVEN** a trap path requested with a method, query string, request body,
  host and headers
- **WHEN** the middleware forwards it to the engine
- **THEN** the engine receives the same method, path, query, body and host; the
  client address remains visible through the forwarding headers; and hop-by-hop
  or client-supplied fingerprint headers are not forwarded

### Requirement: Non-trap requests pass through untouched

Requests whose path does not match the effective trap set SHALL be passed to the
next handler without changing method, path, headers or body and without
buffering the response. The middleware SHALL preserve the underlying response
writer's streaming and connection-upgrade capabilities.

#### Scenario: Normal page load reaches the application

- **GIVEN** a request for `/` or any real application path
- **WHEN** the middleware does not hold that client
- **THEN** the application answers normally and the middleware adds no delay and
  modifies neither request nor response body

#### Scenario: Streaming and upgrades still work

- **GIVEN** an application response that flushes chunks or hijacks the
  connection
- **WHEN** the middleware passes the request to the next handler, including with
  escalation enabled
- **THEN** the response writer still implements the interfaces the application
  needs and data flows without being buffered by the middleware

### Requirement: Excluded paths are never trapped

Paths matching the configured exclude list SHALL bypass trap matching and
escalation and go to the next handler. The default excludes SHALL cover ACME
HTTP challenges (`/.well-known/acme-challenge/*`) and the path `/healthz`.

#### Scenario: ACME challenge is not intercepted

- **GIVEN** the default exclude configuration
- **WHEN** a client requests `/.well-known/acme-challenge/token`
- **THEN** the request reaches the application, even if a trap pattern would
  otherwise match its prefix

#### Scenario: Configured exclude wins over a trap match

- **GIVEN** `excludePaths` contains `/probe-only` and the effective trap regex
  also matches it
- **WHEN** a client requests `/probe-only`
- **THEN** the middleware passes the request to the next handler

### Requirement: Effective trap paths are read from the engine

The middleware SHALL fetch the engine's effective trap pattern regex from
`GET /api/trap-paths` when an admin URL is configured, authenticate with the
configured paths token as a bearer token, and refresh it at the configured
interval. While no regex is available yet (engine down at startup and no
`trapRegex` configured), it SHALL retry at the short retry interval on incoming
requests until the first success. A statically configured `trapRegex` SHALL
serve as the fallback when no admin URL is configured or the fetch fails.

#### Scenario: Engine drops a path the app serves

- **GIVEN** the engine probed an app that serves `/admin`, so its effective set
  no longer contains `/admin`
- **WHEN** the middleware refreshes from `/api/trap-paths` and a client requests
  `/admin`
- **THEN** the request goes to the application, not the engine

#### Scenario: Engine comes up after Traefik

- **GIVEN** the engine was unreachable when Traefik started and no `trapRegex`
  is configured
- **WHEN** the engine becomes available and a request arrives after the retry
  interval
- **THEN** the middleware fetches the regex then and traps matching paths
  instead of waiting for the full refresh interval

#### Scenario: Admin endpoint is unreachable later

- **GIVEN** the middleware has a configured `trapRegex` and the admin URL stops
  answering
- **WHEN** the refresh fails
- **THEN** the last successfully fetched regex, or `trapRegex` if none was ever
  fetched, remains in use

### Requirement: Timeouts separate reply delay from dead-engine detection

The middleware SHALL default `engineTimeout` to 40 seconds, above the engine's
maximum intentional reply delay of 24 seconds, so delayed trap responses are not
cut off. It SHALL bound connection establishment separately with
`connectTimeout` (default 2 seconds) so a dead or unreachable engine is detected
without shortening the reply budget. The `/api/trap-paths` admin fetch SHALL
have its own short timeout (`pathsTimeout`, default 2 seconds) independent of
`engineTimeout`, because the admin API never delays replies intentionally; a
hanging admin port SHALL NOT hold a normal visitor request for the long engine
reply timeout.

#### Scenario: Delayed engine reply is not cut off

- **GIVEN** default configuration and an engine that delays a trap reply by
  several seconds (its normal behaviour)
- **WHEN** a client requests a trap path
- **THEN** the middleware waits for and returns the engine's response instead of
  its fallback

#### Scenario: Unreachable engine is detected quickly

- **GIVEN** an engine address that does not accept connections
- **WHEN** a client requests a trap path
- **THEN** the middleware returns its fallback after the connection attempt
  fails, not after the full engine reply timeout

#### Scenario: Hanging admin port does not delay normal requests

- **GIVEN** an admin URL that accepts connections but never answers, and a
  `pathsTimeout` much shorter than `engineTimeout`
- **WHEN** a client requests a normal path and the refresh/retry fetch is due
- **THEN** the fetch is abandoned after `pathsTimeout` and the request reaches
  the application without waiting for `engineTimeout`

### Requirement: Engine failure fallback is a plain error, not a fake find

If the engine cannot be reached or the call fails, the middleware SHALL answer
a trap-path request with a plain `502 Bad Gateway` response and SHALL NOT serve
fabricated files, credentials or other decoy content. Non-trap requests SHALL
continue to the application normally.

#### Scenario: Engine down, trap path requested

- **GIVEN** the engine is unreachable
- **WHEN** a client requests `/.env`
- **THEN** the response is `502` with the plain text `Bad Gateway`, contains no
  fabricated credentials or file content, and the application is not called

#### Scenario: Engine down, normal path requested

- **GIVEN** the engine is unreachable
- **WHEN** a client requests `/`
- **THEN** the application answers normally

### Requirement: Optional client escalation

When escalation is enabled, the middleware SHALL count distinct non-trap paths
that the application answers with `404` per client within a window, and after
the threshold SHALL hold that client for the hold duration. During a hold,
non-excluded, non-static-asset requests SHALL be answered by the engine's maze
entry instead of the application, until the hold expires. Clients presenting a
configured exempt cookie SHALL NOT be escalated. Escalation SHALL be disabled by
default.

#### Scenario: Wordlist probing from one client escalates only that client

- **GIVEN** escalation enabled with a threshold of three distinct 404 paths
- **WHEN** a client requests three different nonexistent paths that do not match
  the trap regex
- **THEN** that client's next non-excluded request is answered with the engine's
  maze entry, while another client continues to reach the application

#### Scenario: Escalation is off unless configured

- **GIVEN** default configuration (no escalation settings)
- **WHEN** a client requests many distinct nonexistent paths
- **THEN** every response comes from the application and no client is held

### Requirement: Startup validates configuration

Creating the middleware SHALL fail with a clear error when neither an engine URL
nor an admin URL nor a usable trap regex is configured, when the fallback
`trapRegex` does not compile, when a URL is not absolute, or when a configured
timeout or interval is invalid. The middleware SHALL NOT panic on malformed
request paths or engine responses with unusual status codes.

#### Scenario: Missing matching configuration is rejected

- **GIVEN** a plugin configuration without `trapRegex`, `engineURL` or
  `engineAdminURL`
- **WHEN** Traefik instantiates the middleware
- **THEN** middleware creation returns an error and Traefik reports the plugin
  as failed to load

#### Scenario: Invalid timeout is rejected

- **GIVEN** a configuration with `engineTimeout: soon` or
  `connectTimeout: 0s`
- **WHEN** Traefik instantiates the middleware
- **THEN** middleware creation returns an error naming the invalid field
