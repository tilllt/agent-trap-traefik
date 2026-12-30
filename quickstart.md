# Quickstart

Two ways to get going:

- [A. Run the full demo stack](#a-full-demo-stack-docker-compose) — Traefik,
  this middleware, agent-trap and CrowdSec in one `docker compose up`.
- [B. Add the middleware to an existing setup](#b-add-it-to-an-existing-traefik-setup)
  — engine, local plugin, dynamic middleware.

Full reference (configuration, CrowdSec bridge, specs): [README.md](README.md).

## A. Full demo stack (Docker Compose)

Requirements: Docker Engine with Compose v2, `curl`, `openssl` (or replace the
four values in `.env` by hand). The demo binds only to `127.0.0.1`.

```bash
git clone https://github.com/tilllt/agent-trap-traefik.git
cd agent-trap-traefik

cp examples/stack/.env.example .env
for key in AGENT_TRAP_ADMIN_TOKEN AGENT_TRAP_PATHS_TOKEN \
           AGENT_TRAP_CROWDSEC_WEBHOOK_SECRET CROWDSEC_AGENT_PASSWORD; do
  value="$(openssl rand -hex 24)"
  sed -i.bak -E "s|^${key}=.*|${key}=${value}|" .env
done
rm -f .env.bak

docker compose up -d --build
docker compose ps
```

Wait until all services are `healthy` / `running` (the engine depends on the
origin, the bridge on CrowdSec). Then try the routes:

```bash
curl -sS -i http://127.0.0.1:18080/          # 200 ORIGIN HOME (app)
curl -sS -i http://127.0.0.1:18080/admin     # 200 ORIGIN ADMIN (real route kept)
curl -sS -i http://127.0.0.1:18080/.env      # 200 agent-trap decoy (delayed)
curl -sS -i http://127.0.0.1:18080/nope      # 404 from the origin
```

Trigger the whole chain with the engine's simulated AI agent:

```bash
TOKEN="$(grep '^AGENT_TRAP_ADMIN_TOKEN=' .env | cut -d= -f2-)"
docker compose run --rm --no-deps --entrypoint /nodejs/bin/node agent-trap \
  /app/agent-trap.mjs simulate http://traefik --as agent \
  --admin-url http://agent-trap:9090 --token "$TOKEN"

docker compose exec crowdsec cscli decisions list
```

The simulator reports an AI-agent score (about `85/100`, `likely-llm-agent`).
`cscli decisions list` shows a decision with `Source agent-trap`,
`Reason agent-trap/ai-agent`, `Action ban`.

Clean up (including demo data):

```bash
docker compose down -v
```

### What is running

| Service | Purpose |
| --- | --- |
| `traefik` | Traefik 3.8.3 with the middleware loaded as a local plugin; publishes the demo site on `127.0.0.1:18080`. |
| `origin` | Small Python demo app (`examples/origin.py`). |
| `agent-trap` | Engine (`ghcr.io/iam1980/agent-trap:0.6.8`); admin API/dashboard bound to `127.0.0.1:19090`. |
| `agent-trap-crowdsec` | Bridge that verifies the engine webhook and creates CrowdSec decisions. |
| `crowdsec` | CrowdSec 1.8.3 LAPI only; machine `agent-trap-bridge` is registered on startup from `.env`. |

### Notes for the demo

- The demo sets `AGENT_TRAP_CROWDSEC_ALLOW_PRIVATE_IPS=true` because local
  clients use Docker/loopback addresses. Set it to `false` for a public site.
- Only decisions are created; no bouncer is included in the demo. Attach a
  CrowdSec bouncer (Traefik plugin or firewall) to enforce them.
- Host ports: change `STACK_HTTP_PORT` (default `18080`) or `STACK_ADMIN_PORT`
  (default `19090`) in `.env` if they are taken. `STACK_BIND_IP` defaults to
  `127.0.0.1`; keep the admin port private.
- Logs: `docker compose logs -f traefik agent-trap agent-trap-crowdsec crowdsec`.
- The middleware mounts this checkout's `trap.go`, `.traefik.yml` and `go.mod`
  into Traefik, so no plugin-catalog release is needed for the demo.

## B. Add it to an existing Traefik setup

1. **Engine**: run agent-trap with the `/api/trap-paths` endpoint (the demo uses
   `ghcr.io/iam1980/agent-trap:0.6.8`) and point it at your app:

   ```yaml
   agent-trap:
     environment:
       AGENT_TRAP_APP_URL: http://app:3000
       AGENT_TRAP_ADMIN_TOKEN: <admin/dashboard token>
       AGENT_TRAP_PATHS_TOKEN: <token for GET /api/trap-paths only>
       AGENT_TRAP_SECRET: <engine secret>
     volumes:
       - agent-trap-data:/data
   ```

2. **Plugin files** (local mode, no catalog entry required): clone this
   repository into Traefik's local plugin directory:

   ```bash
   mkdir -p plugins-local/src/github.com/tilllt
   git clone https://github.com/tilllt/agent-trap-traefik.git \
     plugins-local/src/github.com/tilllt/agent-trap-traefik
   ```

3. **Traefik static config**:

   ```yaml
   experimental:
     localPlugins:
       agenttrap:
         moduleName: github.com/tilllt/agent-trap-traefik
   ```

4. **Traefik dynamic config** — attach the middleware to your router (or set it
   as an entryPoint default middleware):

   ```yaml
   http:
     middlewares:
       agenttrap:
         plugin:
           agenttrap:
             engineURL: http://agent-trap:8080
             engineAdminURL: http://agent-trap:9090
             enginePathsToken: <same AGENT_TRAP_PATHS_TOKEN>
             escalateAfter: 0
     routers:
       app:
         rule: Host(`app.example`)
         service: app
         middlewares: [agenttrap]
   ```

5. **Verify**: request a trap path such as `/.env` directly from your app
   (expect 404/410 without the middleware); through Traefik it should now take
   the engine's delay and return a decoy, while normal routes stay unchanged.

If the engine does not have `/api/trap-paths` yet, omit `engineAdminURL` and
pass `trapRegex` from `agent-trap snippet traefik` instead; see
[README.md](README.md#configuration). To send classified AI-agent sessions to
CrowdSec, see [CrowdSec trigger](README.md#crowdsec-trigger-optional).
