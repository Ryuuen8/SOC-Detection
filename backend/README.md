# SIEM backend

FastAPI service for durable event ingestion, normalization, Redis Stream workers, hot-reloadable detection rules, and SQL event/alert storage. Python 3.11+ is supported.

## Start the full stack

From the repository root:

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD and optionally BOOTSTRAP_API_KEY in .env.
docker compose up --build
```

The API docs are at `http://localhost:8000/docs`. HTTP JSON ingestion is available at `/api/v1/ingest` (also `POST /api/v1/events`) and requires an `X-API-Key` or Bearer token. Alerts are listed at `/api/v1/alerts`; rules are listed at `/api/v1/rules`; normalized events can be queried at `GET /api/v1/events`. Syslog UDP and TCP listeners bind to port 514. Set `SIEM_ALLOWLIST` to comma-separated IPs/CIDRs to exclude matching source addresses from detections.

If `BOOTSTRAP_API_KEY` is unset, create an agent or admin token after the stack starts:

```bash
docker compose exec app python -m app.cli create-key --agent-id edge-agent-01 --source-name "Branch endpoint" 
docker compose exec app python -m app.cli create-key --agent-id soc-admin --source-name "SOC administrator" --admin
```

The raw token is displayed once. Use it as `X-API-Key`. Keys are stored in PostgreSQL as SHA-256 hashes with agent metadata.

## Optional Keycloak RBAC

API-key-only mode remains the default. To enable the local Keycloak profile:

1. Set a unique `KEYCLOAK_ADMIN_PASSWORD` and `OIDC_ENABLED=true` in the root `.env`.
2. Copy `frontend/.env.example` to `frontend/.env.local`.
3. Start the profile with `docker compose --profile sso up -d`.
4. Open `http://localhost:8080`, create a user in the imported `soc` realm, and assign `soc-analyst`, `soc-operator`, or `soc-admin`.
5. Start the frontend and sign in from the Credentials dialog.

Keycloak is bound to localhost and runs in development mode in this profile. Use HTTPS, production Keycloak configuration, and a persistent external Keycloak database for shared deployments. See [the authentication decision](../docs/authentication-decision.md) for issuer/audience settings and role scopes.

## Local development

Start Redis and PostgreSQL, set `REDIS_URL`, `DATABASE_URL`, and (optionally) `RULES_DIR`, install requirements, then run from this directory:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m app.db.migrate
uvicorn app.api.main:app --reload
```

Without `DATABASE_URL`, alert and event storage defaults to SQLite at `./siem.db`. Configure `SYSLOG_HOST` and `SYSLOG_PORT` for local Syslog binding. `MAX_PAYLOAD_BYTES`, `INGEST_RATE_LIMIT_PER_MIN` (legacy alias: `RATE_LIMIT_PER_MINUTE`), `STREAM_WORKERS`, `EVENT_RETENTION_DAYS`, and `RETENTION_SWEEP_SECONDS` tune ingestion and retention behavior.

## Pipeline and rules

HTTP and Syslog collectors append raw envelopes to Redis Stream `stream:raw_events`. Consumer group `siem-workers` persists normalized event batches, evaluates Redis sliding windows, writes generated alerts to `stream:alerts_outbox`, then acknowledges processed input. Pending records are recovered with `XPENDING`/`XCLAIM`. Malformed envelopes are copied to `stream:dlq` before acknowledgment. A separate alert writer persists alerts and links them to contributing event rows.

Detection YAML lives under the root `rules/` directory, bind-mounted at `/app/rules` in Compose. Valid edits are polled and hot-reloaded without restarting the app. `POST /api/v1/admin/rules/reload` supports manual reload and requires an admin API key. Invalid syntax or schema changes leave the last good ruleset active.

The database schema is created at application startup; `python -m app.db.migrate` provides a manual schema creation entry point. `tests/test_siem_bruteforce.py` covers Redis recovery, rule reloads, authentication/throttling, event persistence, and alert linkage. Run it in Compose with:

```bash
docker compose exec app pytest
```

The integration suite uses Redis logical database 15 and flushes that database between tests. Keep DB 15 reserved for tests.
