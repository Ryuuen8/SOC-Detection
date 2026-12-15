# SIEM backend guide

This document describes the ingestion, normalization, detection, and storage backend in `backend/app`. For the product purpose and end-to-end architecture, start with the [system overview](system-overview.md). This guide covers API usage, event formats, rules, key management, alert output, and operations.

## Pipeline

```mermaid
flowchart LR
    A[Authenticated HTTP agents] --> Q[Redis Stream raw_events]
    B[Syslog UDP/TCP 514] --> Q
    Q --> D[Consumer group siem-workers]
    D --> N[Normalize and batch persist]
    N --> E[Redis sliding-window rules]
    E --> O[Redis alert outbox]
    O --> F[SQL alerts and alert_events]
    N --> DB[(normalized_events)]
    E --> G[Redis active-response channel]
    H[Hot-reloaded YAML rules] --> E
```

1. **Ingestion:** `app/api/main.py` authenticates HTTP agents, applies a Redis sliding-window rate limit and request-size limit, then appends the raw body to `stream:raw_events` before returning `202`. `app/ingestor/syslog.py` writes UDP/TCP Syslog records to the same stream.
2. **Normalization:** `app/normalizer/decoders.py` converts accepted JSON, Linux SSH/PAM/firewall/auditd text, web access logs, and Windows Security XML/JSON into a `SecurityEvent`. The consumer batches normalized inserts into PostgreSQL/SQLite before evaluating the events.
3. **Correlation:** Consumer group `siem-workers` uses `XPENDING`/`XCLAIM` to recover messages left pending by a stopped worker. `app/engine/correlator.py` maintains sorted-set windows in Redis. Rule selections support exact values, `in`, `regex`, and `contains`; nested fields can scope `group_by` and distinct-value windows.
4. **Alerting:** Detection results go to `stream:alerts_outbox`; an alert writer persists alerts and links contributing events through `alert_events`. Redis cooldown keys suppress repeat alerts, and a JSON response action is published on `siem:active-response` after persistence.

## Run the service

From the repository root, copy the local environment template, set a database password, and start the full stack:

```bash
cp .env.example .env
docker compose up --build
```

This starts the API on port 8000, Redis with AOF persistence, PostgreSQL, and Syslog over UDP/TCP port 514. Redis stream data is stored in named volume `redis_data`; database records are stored in `postgres_data`. Browse to `http://localhost:8000/docs` for the OpenAPI UI. To allow host-specific or internal scanner traffic to be excluded from detections, set `SIEM_ALLOWLIST` to a comma-separated list of IP addresses or CIDRs, for example:

```bash
SIEM_ALLOWLIST=192.0.2.0/24,2001:db8::/32 docker compose up --build
```

For local development, run Redis and PostgreSQL separately, install dependencies from `backend/requirements.txt`, set `REDIS_URL` and `DATABASE_URL`, and start Uvicorn from the `backend` directory:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.api.main:app --reload
```

Without `DATABASE_URL`, alert storage defaults to `sqlite+aiosqlite:///./siem.db` in the process working directory. Syslog binds to `0.0.0.0:514` by default; configure `SYSLOG_HOST` and `SYSLOG_PORT` to change this.

## HTTP API

### Submit an event

`POST /api/v1/ingest` (alias: `POST /api/v1/events`) accepts a JSON object and returns HTTP `202` after Redis confirms the raw record is in `stream:raw_events`. Requests require an active API key in `X-API-Key` or `Authorization: Bearer ...`.

```bash
curl -X POST http://localhost:8000/api/v1/ingest \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: YOUR_AGENT_TOKEN' \
  -d '{
    "timestamp": "2026-11-19T12:00:00Z",
    "host": {"name": "web-01", "os": "linux"},
    "source": {"ip": "198.51.100.24"},
    "user": {"name": "admin"},
    "event": {"category": "authentication", "outcome": "failure"}
  }'
```

The endpoint also accepts a raw log line encoded as a JSON string, for example `"Failed password for admin from 198.51.100.24 port 5222 ssh2"`. Requests are limited by `MAX_PAYLOAD_BYTES` (default 1 MiB) and `INGEST_RATE_LIMIT_PER_MIN` (default 120 per API key/client IP in a sliding 60-second window; `RATE_LIMIT_PER_MINUTE` remains a legacy alias). Exceeding the request limit returns `413`; exceeding the rate limit returns `429` with `Retry-After`. For Syslog, send the plain log line directly to UDP or TCP port 514. TCP input is framed one record per line. All HTTP responses are also published as `http_access` web events with the full path/query string, status code, and user agent.

### Retrieve alerts

`GET /api/v1/alerts?limit=100` returns the latest alerts and requires an API key. `limit` ranges from 1 to 1000. Each alert includes `rule_id`, `severity` (1–15), MITRE tactic and technique, `matched_events`, source/host/user context, and an optional response action.

`GET /api/v1/rules` returns the active YAML rule definitions for the detections page and requires an API key.

`GET /api/v1/events` searches persisted normalized events. Supported query parameters include `start`, `end`, `source_ip`, `host_name`, `user_name`, `category`, `destination_port`, `http_path`, `event_outcome`, `q`, `limit`, and `offset`. This route requires an API key, as do `GET /api/v1/alerts`, `GET /api/v1/rules`, and `GET /api/v1/alerts/{alert_id}/events`. `GET /api/v1/alerts` also accepts `mitre_tactic` and `rule_id` filters.

`POST /api/v1/admin/rules/reload` validates and applies all rule files without restarting. It requires an admin key and returns `loaded`, `updated`, `removed`, and `rejected` arrays. Invalid YAML or a schema error appears in `rejected`; the active rules stay unchanged.

### Health

`GET /api/v1/health` checks Redis connectivity. The root endpoint `GET /` returns service status and the docs location.

## Normalized event shape

The `SecurityEvent` model in `app/schemas/events.py` uses ECS-inspired fields:

| Field | Meaning |
| --- | --- |
| `event_id` | Unique identifier, generated when missing |
| `timestamp` | Event time; current UTC time is used when input is missing or unparseable |
| `host.name`, `host.os` | Target system identity |
| `source.ip` | Remote source address |
| `user.name` | Account involved in authentication |
| `event.category` | `authentication`, `network`, `web`, or `process` |
| `event.outcome` | `failure`, `success`, `blocked`, or `unknown` |
| `destination.ip`, `destination.port` | Network destination fields |
| `network.protocol`, `network.tcp_flags` | Protocol and observed TCP flags |
| `http.method`, `http.path`, `http.status_code` | Web request fields |
| `process.name`, `process.command_line` | Host process execution telemetry |
| `event.action`, `event.code`, `logon_type` | Source-specific authentication context |
| `raw_log` | Original string or JSON representation |

Supported log forms include:

- Linux SSH `Failed password` and `Invalid user` messages, plus PAM `authentication failure` records. Syslog hostnames are extracted from conventional `sshd` lines.
- Windows Security event IDs 4625 (failure) and 4624 (success) in XML or JSON, including computer, timestamp, username, source address, and logon type.
- Structured authentication JSON. HTTP status 401/403 is treated as failure; 2xx is treated as success when no explicit outcome is supplied.
- Firewall drop records from UFW/iptables/nftables, including source/destination addresses, destination port, protocol, and TCP flags.
- Nginx/Apache combined access lines and structured web JSON containing client, request, and response fields.
- auditd `EXECVE` records, Sysmon-style process JSON, and command-history text for common host discovery commands.

For the most reliable correlation, include a timestamp, host name, source IP, username, and explicit event outcome in agent JSON.

## Detection rules

Rules are declared in the repository root `rules/` directory and mounted at `/app/rules` in Compose. The files bundle individual rules with Sigma v2 metadata (`title`, UUIDv4 `id`, `status`, `references`, `logsource`, `detection`, `falsepositives`, `level`, and ATT&CK tags). Each file uses a top-level `rules` list so the local engine can load multiple Sigma-shaped rules together. The filesystem watcher uses polling to detect `.yml` and `.yaml` changes across Docker bind mounts; it validates the complete candidate ruleset before swapping. Manual reload is available through the admin API. The evaluator supports these rule options:

| Option | Purpose |
| --- | --- |
| `rule_id`, `name`, `description` | Alert identity and summary |
| `severity` | Wazuh-style severity from 1 through 15 |
| `mitre_tactic`, `mitre_technique` | ATT&CK mapping |
| `selection` | Exact field values, OR lists, and Sigma modifiers `|contains`, `|startswith`, `|endswith`, `|re`, `|in`, and `|all` |
| `timeframe` | Sliding window in seconds |
| `group_by` | Fields whose values scope a window; `group_mode: any` evaluates each populated field independently |
| `threshold` | Minimum number of events in the window |
| `distinct_field`, `distinct_threshold` | Optional minimum number of unique field values |
| `distinct_fields`, `distinct_thresholds` | Multiple unique-value checks; any configured distinct threshold may satisfy the condition |
| `alternates` | Additional selection/threshold variants for the same rule ID |
| `cooldown` | Seconds before the same rule/group can alert again |
| `correlation_window` | Marks success-correlation rules |
| `correlation_type` | Marks a correlation-only rule emitted by a related detection flow |
| `response` | `block_source` emits a block action; other values emit a notify action |

Rules with `threshold: 1` evaluate immediately without creating a Redis sliding-window key. Stateful rules use Redis sorted sets with a Wazuh-style frequency/timeframe threshold. ATT&CK tactic tags use Sigma's lowercase underscore form (`attack.credential_access`) and technique tags use `attack.t1110.001`.

| Rule | Detection condition | Severity | ATT&CK |
| --- | --- | ---: | --- |
| 1001 | At least 5 failures from one source IP against one host in 60 seconds | 10 | T1110.001 |
| 1002 | At least 10 failures from one source IP across at least 3 usernames in 300 seconds | 11 | T1110.003 |
| 1003 | At least 15 failures against a host or username from at least 4 source IPs in 180 seconds | 12 | T1110.004 |
| 1004 | A success from an IP or username associated with a 1001–1003 breach in the preceding 900 seconds | 15 | T1110 |
| 2001 | 15 blocked connections from one IP across at least 10 ports or 5 destination hosts in 60 seconds | 8 | T1046 |
| 2002 | A malformed TCP flag probe, or 20 SYN drops from one IP in 30 seconds | 9 | T1046 |
| 2003 | At least 25 web 403/404 responses across 15 paths from one IP in 60 seconds | 8 | T1595.002 |
| 2004 | At least 3 distinct sensitive-file/admin path probes from one IP in 120 seconds | 10 | T1595.003 |
| 2005 | At least 4 distinct discovery commands from one user on one host in 120 seconds | 9 | T1087 |
| 2006 | A 1001–1003 brute-force alert follows 2001–2004 reconnaissance from the same IP within 900 seconds | 14 | T1046 |
| 2007 | DNS AXFR zone-transfer request | 11 | T1590.002 |
| 2008 | At least 20 NXDOMAIN replies from one source in 60 seconds | 7 | T1590.002 |
| 3001–3003 | LSASS access, SAM hive export, and Linux shadow-file access | 15 | T1003 |
| 3004–3006, 3009 | Password/API-key searches, shell history, private keys, and cloud credential files | 11 | T1552 |
| 3007–3008 | RC4 Kerberos TGS burst and AS-REP requests without pre-authentication | 11 | T1558 |
| 5001 | BloodHound, SharpHound, and LDAP enumeration commands | 11 | T1069.002 |
| 5002–5003 | Windows share-access bursts and repeated `smbclient -L` enumeration | 7 | T1135 |
| 9001 | Same source IP or host triggers alerts in at least two ATT&CK tactics within 30 minutes | 15 | Cross-tactic correlation |

Rules 1001–1003 record recent source/account keys for rule 1004. The success event emits a critical alert with the failure event IDs that established the recent breach.

`rules/reconnaissance.yml`, `rules/credential_access.yml`, and `rules/discovery.yml` split the suite by tactic. Rule 2006 preserves the earlier recon-to-brute-force correlation. Rule 9001 tracks emitted rule tactics per source IP and host in a 30-minute Redis window. Global `SIEM_ALLOWLIST` and per-rule `allowlist` CIDRs suppress matching source addresses before detection.

## Alerts and active response

Alerts are persisted in the `alerts` SQL table. Redis cooldown keys handle rule/group throttling; the alert primary key protects persistence retries. Alert response JSON is also published to Redis Pub/Sub channel `siem:active-response`. Example block action:

```json
{"action":"block","ip":"198.51.100.24","duration_seconds":3600}
```

The channel is an integration hook. A separate, privileged response worker should subscribe to it and apply firewall actions; the API process does not directly change host firewall rules.

## Code map

- `app/api/main.py` — FastAPI routes and worker lifecycle
- `app/ingestor/syslog.py` — Syslog UDP/TCP collectors
- `app/normalizer/decoders.py` — JSON, Linux, and Windows decoders
- `app/schemas/events.py` — Unified event and alert schemas
- `app/engine/correlator.py` — Rule loading and Redis sliding-window evaluator
- `app/engine/registry.py` — Pydantic validation, hot reload, filesystem watcher
- `rules/credential_access.yml` — Brute force, credential dumping, credentials in files, and Kerberos detections
- `app/alerts/store.py` — SQLAlchemy alert persistence
- `app/core/security.py` — API-key and optional OIDC authentication, scope checks, and Redis rate limiting
- `app/workers/stream_worker.py` — Redis consumer groups, recovery, DLQ, and alert writer
- `tests/test_siem_bruteforce.py` — Burst, allowlist, decoding, and success-correlation scenarios
- `rules/reconnaissance.yml` — Network, web, DNS scanning, and recon-to-brute-force rules
- `rules/discovery.yml` — Host/account, BloodHound/LDAP, SMB, and cross-tactic detections
- `tests/test_mitre_tactics_suite.py` — Sigma metadata, modifier, decoder, correlation, and kill-chain coverage
- `tests/test_siem_reconnaissance.py` — Recon decoders, sliding-window scans, and kill-chain scenarios

## Operational boundaries

- API keys are only shown once at creation; only SHA-256 hashes and agent metadata are stored. If `BOOTSTRAP_API_KEY` is configured it grants admin rights and should be a long random secret. Without it, create an admin token using the CLI below. API keys remain the default; optional Keycloak OIDC scopes are available through the `sso` Compose profile. See [Authentication decision](authentication-decision.md).
- Create a key with `docker compose exec app python -m app.cli create-key --agent-id edge-01 --source-name "Edge sensor"`; add `--admin` for rule reload privileges.
- Raw telemetry and alert outbox records remain pending in durable Redis Streams until persistence and correlation work is complete. Processed stream entries are acknowledged and removed; normalized event payloads are retained in SQL for `EVENT_RETENTION_DAYS` (default 30). Malformed stream messages are copied to `stream:dlq` for inspection.
- Redis uses AOF with `appendfsync everysec`; a hard host failure can still lose the most recent fsync interval. Persist both named volumes when backing up the local stack.
- Rule edits are hot-reloaded, but a broken candidate keeps the last known-good rules active. Check application logs or the admin reload response for validation errors.
- CIDR allowlisting is based on normalized `source.ip` and applies before correlation. Syslog input itself is not API-key authenticated; restrict its network exposure with firewall rules.
- The app currently provides a response action hook over Redis Pub/Sub, but does not execute privileged firewall changes itself.
- The Compose integration suite uses Redis logical database 15 and flushes it between tests; keep that database reserved for test runs.

