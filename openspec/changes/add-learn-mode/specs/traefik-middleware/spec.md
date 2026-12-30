# traefik-middleware

## ADDED Requirements

### Requirement: Learn mode verifies a candidate path against the application

When `learn: true` is configured, the middleware SHALL pass the first request
for a method and path matching the effective trap regex to the application and
observe its response status. A `404` or `410` response SHALL mark that path
missing and arm trapping for later requests; any other status SHALL mark it
application-owned and keep passing it through. With `learn` omitted or false
the existing immediate-trap behaviour SHALL remain unchanged.

#### Scenario: Missing path is armed after the first application check

- **GIVEN** `learn: true` and a trap path that the application answers with 404
- **WHEN** the first request arrives
- **THEN** the application receives it and answers 404, and the engine is not
  called
- **WHEN** the next request for that path arrives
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
- **WHEN** GET and POST `/admin` are requested
- **THEN** GET is armed after the first 404 and POST keeps reaching the
  application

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
