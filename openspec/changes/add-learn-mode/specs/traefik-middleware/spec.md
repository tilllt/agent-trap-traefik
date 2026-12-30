# traefik-middleware

## ADDED Requirements

### Requirement: Learn mode verifies a candidate path against the application

With `learn: true`, the middleware SHALL pass requests for a matching method and
path to the application and observe responses until the path is classified. A
path SHALL be armed for trapping only after `learnThreshold` (default `2`)
responses of `404` or `410`; a single such response SHALL NOT arm it. Any other
status SHALL mark the path app-owned and pass it through. With `learn` omitted
or false, immediate trapping SHALL remain unchanged.

#### Scenario: Missing path is armed after repeated application checks

- **GIVEN** `learn: true`, the default `learnThreshold` and a trap path that
  the application answers with 404
- **WHEN** the first request arrives
- **THEN** the application receives it and answers 404, and the engine is not
  called
- **WHEN** the second request arrives
- **THEN** the application receives it again and answers 404, and the path is
  armed
- **WHEN** the third request arrives
- **THEN** it goes to the engine and receives the decoy

#### Scenario: Application-owned path is never trapped

- **GIVEN** `learn: true` and a trap-candidate path that the application answers
  with 200, 3xx, 401, 403 or 500
- **WHEN** that path is requested repeatedly
- **THEN** every request reaches the application and the engine is never called

### Requirement: Learn decisions are method-specific, bounded and expire

Learned decisions SHALL apply per HTTP method and path and SHALL expire after
`learnTTL` (default `24h`), being re-learned on the next request. The in-memory
table SHALL be bounded and SHALL NOT add a background goroutine. Invalid or
non-positive `learnTTL` SHALL fail middleware creation with an error naming the
field.

#### Scenario: Learning is method-specific

- **GIVEN** `learn: true`, GET `/admin` returns 404, POST `/admin` returns 200
- **WHEN** GET `/admin` is requested twice
- **THEN** GET is armed after the second 404 and POST keeps reaching the
  application

#### Scenario: A single 404 does not arm a path

- **GIVEN** `learn: true` with the default threshold, and the application
  answers 404 for `/.env`
- **WHEN** one request for `/.env` arrives
- **THEN** it reaches the application and a subsequent request still reaches
  the application instead of the engine

#### Scenario: Invalid learn threshold is rejected

- **GIVEN** `learnThreshold: -1`
- **WHEN** the middleware is created
- **THEN** creation fails with an error naming `learnThreshold`

#### Scenario: Expired decision is learned again

- **GIVEN** a path marked missing whose `learnTTL` has elapsed and the
  application now answers 200
- **WHEN** the next request arrives
- **THEN** it reaches the application, the path becomes application-owned and is
  not trapped

#### Scenario: Invalid learn TTL is rejected

- **GIVEN** `learnTTL: soon` or `learnTTL: 0s`
- **WHEN** the middleware is created
- **THEN** creation fails with an error naming `learnTTL`
