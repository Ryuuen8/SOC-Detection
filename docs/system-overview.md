# SIEM/SOC System Overview

## 1. Purpose

My Detection Tool is a small, self-hosted SIEM/SOC foundation. It collects security telemetry from endpoint agents, web applications, and network devices; converts different log formats into one event model; evaluates detection rules; stores events and alerts for investigation; and presents the results in a browser interface.

The current detection focus is three MITRE ATT&CK tactics:

| Tactic | ATT&CK ID | Coverage examples |
| --- | --- | --- |
| Reconnaissance | TA0043 | Firewall scan activity, web path enumeration, DNS AXFR and NXDOMAIN behavior |
| Credential Access | TA0006 | Brute force, password spraying, credential dumping indicators, credential files, Kerberos roasting |
| Discovery | TA0007 | Host/account command bursts, BloodHound/LDAP, SMB share enumeration |

It is designed for local Docker Compose use and development. It is not a managed SOC service, a full endpoint agent, or a complete Sigma rule translation engine. Rules are Sigma-shaped and use the project’s local correlation extensions. The long-term target and full MITRE ATT&CK roadmap are recorded in [Project scope and roadmap](project-scope-and-roadmap.md).

## 2. Main Components

```mermaid
flowchart LR
    subgraph Sources[Telemetry sources]
        Linux[Linux endpoints / audit logs]
        Windows[Windows Security / Sysmon events]
        Network[Firewall / DNS / Syslog]
        Web[Web app / reverse proxy]
    end
    subgraph Collect[Collection and processing]
        API[FastAPI HTTP ingest]
        Syslog[UDP and TCP Syslog :514]
        Stream[(Redis Stream: raw_events)]
        Worker[Stream consumer workers]
        Decode[Decoders and normalizer]
        Rules[Hot-reloaded rules]
        Correlator[Redis correlation engine]
        Outbox[(Redis alert outbox)]
    end
    subgraph Store[Persistence and response]
        DB[(PostgreSQL)]
        PubSub[Active-response Pub/Sub]
    end
    UI[React analyst UI]
    Linux --> Syslog
    Windows --> API
    Network --> Syslog
    Web --> API
    API --> Stream
    Syslog --> Stream
    Stream --> Worker --> Decode
    Decode --> DB
    Decode --> Correlator
    Rules --> Correlator
    Correlator --> Outbox --> DB
    Correlator --> PubSub
    DB --> UI
    API --> UI
```

### Services

- **`app`** runs FastAPI, the UDP/TCP Syslog listeners, Redis Stream consumers, the correlator, the rule watcher, and retention cleanup.
- **`redis`** holds the durable raw-event and alert streams, consumer-group state, sliding-window state, cooldown keys, and cross-tactic activity windows. AOF persistence is enabled and stored in the `redis_data` volume.
- **`postgres`** stores API-key hashes, normalized event records, alerts, and alert-to-event links. Data is stored in the `postgres_data` volume.
- **`frontend`** is a Vite + React analyst interface. It reads the API for overview, alerts, detections, normalized events, and collector status. The frontend is started separately during local development; it is not a Compose service in the current stack.
- **Optional SSH lab services** are available under the Compose `lab` profile. They use an internal-only Docker network and are intended for isolated detection tests.

## 3. Event Flow

1. **A source sends telemetry.** HTTP/JSON agents and web apps use `POST /api/v1/ingest`. Network devices and host log forwarders can send Syslog to UDP or TCP port 514. FastAPI access telemetry (all HTTP responses, with the full path/query and user agent) is published as web events, which allows fuzzing against this backend to be detected.
2. **The collector writes to Redis Streams.** The HTTP route returns `202 Accepted` after Redis accepts the raw envelope into `stream:raw_events`. Syslog records use the same stream. This separates collection from rule evaluation.
3. **A worker normalizes the record.** The `siem-workers` consumer group reads stream entries and runs the decoders. Supported formats include Linux SSH/PAM and audit records, Windows Security XML/JSON events, Sysmon-style process data, firewall logs, web access logs, and DNS query logs.
4. **The event is persisted and evaluated.** Normalized events are inserted in batches into `normalized_events`; then each event is evaluated against the active rule snapshot. Detection windows are stored in Redis sorted sets.
5. **Alerts are queued and saved.** Correlation results enter `stream:alerts_outbox`. The alert writer persists each alert and associates its contributing event IDs in `alert_events`.
6. **The UI and response hook can consume results.** The UI queries events, rules, and alerts through the API. Alert response JSON is published on Redis Pub/Sub channel `siem:active-response` for an external response consumer.

### Reliability behavior

- Raw and alert streams use Redis consumer groups. A restarted worker can recover pending work with `XPENDING` and `XCLAIM`.
- Malformed raw records are copied to `stream:dlq` with their source stream ID and parsing error before acknowledgment.
- The worker leaves records pending when persistence or correlation fails so they can be retried.
- Redis uses AOF with `appendfsync everysec`. This protects stream data across normal container restarts; a host crash can still lose the most recent unsynced interval.
- Event data is retained in SQL for `EVENT_RETENTION_DAYS` (default 30). A background task periodically removes older normalized events.

## 4. Normalized Event Model

The `SecurityEvent` model is ECS-inspired. It keeps common fields stable while source-specific details remain available in `labels` and `raw_log`.

```json
{
  "timestamp": "2026-11-19T12:00:00Z",
  "host": {"name": "edge-01", "os": "linux"},
  "source": {"ip": "198.51.100.24"},
  "user": {"name": "admin"},
  "event.category": "authentication",
  "event.outcome": "failure",
  "raw_log": "Failed password for admin from 198.51.100.24 port 5222 ssh2"
}
```

Common categories are `authentication`, `network`, `web`, and `process`. Useful category-specific fields include:

- Network: `destination.ip`, `destination.port`, `network.protocol`, `network.tcp_flags`, `dns.query_name`, `dns.query_type`, `dns.response_code`.
- Web: `http.method`, `http.path`, `http.status_code`.
- Process: `process.name`, `process.command_line`, `process.target_name`, `process.access_mask`, `process.object_name`.
- Shared context: `event_id`, `timestamp`, `host.name`, `host.os`, `source.ip`, `user.name`, `event.code`, `event.action`, and `raw_log`.

Send the actual source/client IP whenever available. When a web app runs behind a proxy, it should use a platform-provided, trusted client-IP header. The SIEM cannot infer the original client address if the source sends only a proxy address.

## 5. Detection Engine and Rule Files

Rules live in the root `rules/` folder, which Compose bind-mounts into the application container. The watcher polls the mounted folder and validates a complete candidate ruleset before swapping it into service. Invalid YAML or schema data leaves the last known-good rules active. Admins can also request a reload with `POST /api/v1/admin/rules/reload`.

The rule files bundle Sigma-style rule documents in a project-level `rules` list. Each rule carries Sigma metadata such as `title`, UUIDv4 `id`, `status`, `references`, `logsource`, `detection`, `falsepositives`, `level`, and `tags`. The engine also uses local fields such as `rule_id`, `severity`, `timeframe`, `group_by`, and `distinct_field` to implement alert IDs and stateful correlation.

| File | Purpose and representative rules |
| --- | --- |
| [`reconnaissance.yml`](../rules/reconnaissance.yml) | `2001`–`2004` network/web scans, `2007`–`2008` DNS enumeration, and `2006` recon-to-brute-force correlation |
| [`credential_access.yml`](../rules/credential_access.yml) | `1001`–`1004` brute force and compromise; `3001`–`3009` LSASS/SAM/shadow, secrets in files/history/keys, and Kerberos |
| [`discovery.yml`](../rules/discovery.yml) | `2005` host/account command burst, `5001` BloodHound/LDAP, `5002`–`5003` SMB, and `9001` cross-tactic escalation |

The evaluator supports exact values, OR lists, and Sigma-style `|contains`, `|startswith`, `|endswith`, `|re`, `|in`, and `|all` matching. Nested fields such as `http.path`, `dns.query_type`, and `process.command_line` can be used in selectors, grouping, and distinct-value counting. A rule with `threshold: 1` is evaluated immediately; larger thresholds use Redis sliding windows and optional distinct-field thresholds.

Rule 9001 tracks **alerts that have fired** for the same source IP or host. When alerts span two or more distinct tactics within 30 minutes, it emits a severity-15 cross-tactic alert. It does not claim a kill chain based solely on events that did not match a detection rule.

## 6. Storage and Investigation

| Table | Contents |
| --- | --- |
| `api_keys` | SHA-256 API-key hashes and agent/source metadata; raw keys are only shown at creation |
| `normalized_events` | Event time, source/destination fields, category/outcome, event payload, and raw log |
| `alerts` | Rule identity, severity, ATT&CK mapping, context, status, and response data |
| `alert_events` | Many-to-many links from an alert to the normalized events that contributed to it |

The event-search endpoint supports time range, category, source, host, user, destination port, HTTP path, free-text query, limit, and offset filters. Alert listing supports rule and ATT&CK tactic filters. This gives analysts a persisted timeline and alert evidence links; historical backtesting is not currently a separate product workflow.

## 7. HTTP API

| Method and path | Purpose | Authentication |
| --- | --- | --- |
| `POST /api/v1/ingest` | Submit one JSON event or raw log encoded as a JSON string | Agent API key (`X-API-Key` or Bearer token) |
| `POST /api/v1/events` | Ingestion alias | Agent API key |
| `GET /api/v1/alerts` | List/filter persisted alerts | API key required |
| `GET /api/v1/events` | Search normalized event history | API key required |
| `GET /api/v1/alerts/{alert_id}/events` | Return events linked to one alert | API key required |
| `GET /api/v1/rules` | View the active rule snapshot | API key required |
| `POST /api/v1/admin/rules/reload` | Validate and hot-reload rule files | Admin API key required |
| `GET /api/v1/health` | Check Redis connectivity | No key required |

Ingestion is protected by a Redis-backed per-key/source-IP sliding-window limit (`INGEST_RATE_LIMIT_PER_MIN`, default 120 per minute; the older `RATE_LIMIT_PER_MINUTE` name is still accepted) and a request body limit (`MAX_PAYLOAD_BYTES`, default 1 MiB). A rate-limit response is `429` with `Retry-After`; oversized payloads receive `413`.

## 8. Connecting an Application or Agent

Create a key after starting the backend:

```bash
docker compose exec app python -m app.cli create-key \
  --agent-id web-prod \
  --source-name "Production web application"
```

Use the returned key in server-side code only. Do not embed it in browser JavaScript or a public frontend environment variable. A Vercel application can post a small normalized event to the SIEM from server-side code when a route returns a relevant 403/404. The SIEM must be reachable at a public HTTPS address from Vercel; Docker service names and `127.0.0.1` are private to the local machine.

Example event body:

```json
{
  "timestamp": "2026-11-19T12:00:00Z",
  "source": {"ip": "198.51.100.24"},
  "http": {"method": "GET", "path": "/.env", "status_code": 404},
  "event.category": "web",
  "event.outcome": "failure"
}
```

For a web-enumeration alert, Rule 2003 needs at least 25 qualifying 403/404 records across 15 distinct paths from the same source IP in 60 seconds. Reporting only route requests without the response status will not satisfy that rule.

## 9. Local Setup and Daily Operation

1. Copy `.env.example` to `.env` and set a strong `POSTGRES_PASSWORD`. Optionally set a long random `BOOTSTRAP_API_KEY`; that value receives admin rights.
2. Start the backend services from the repository root:

   ```bash
   docker compose up --build -d
   docker compose ps
   ```

3. If no bootstrap key is configured, create an API key with the CLI shown above. Use `--admin` for an administrator key.
4. Start the frontend separately:

   ```bash
   cd frontend
   npm install
   npm run dev
   ```

5. Open the frontend shown by Vite (typically `http://localhost:5173`) or the API documentation at `http://localhost:8000/docs`.
6. To edit detections, change a `.yml` file under `rules/`; valid changes are hot-reloaded. To validate immediately, call the admin reload endpoint with an admin key.
7. Run backend tests with `docker compose exec app pytest`.

The Compose stack publishes API port 8000 and Syslog UDP/TCP port 514. Restrict Syslog reachability at the host firewall: Syslog does not use the HTTP API-key authentication flow. For scanner/noise exclusions, set `SIEM_ALLOWLIST` to comma-separated IPs/CIDRs.

## 10. Current Scope and Boundaries

- The project provides collectors and decoders; it does not automatically install endpoint agents or configure Linux auditd, Sysmon, firewalls, DNS servers, or web applications to send telemetry.
- All HTTP API endpoints except `GET /api/v1/health` require an API key (the analyst UI saves one from the top bar, shared with its Events page). Syslog is unauthenticated and should be limited to trusted network sources.
- The active-response channel publishes action payloads; this application does not itself modify iptables, UFW, Windows Firewall, or Vercel configuration.
- The local rule format supports the listed selectors, modifiers, and correlation extensions. It is not a general Sigma compiler and does not implement arbitrary Sigma condition expressions or all Sigma backends.
- Frontend investigation pages present triage candidates; case creation, analyst notes, and a full ticketing workflow are not implemented in the backend.
- PostgreSQL and Redis named volumes contain operational data. Back up both volumes before deleting or recreating them.

## 11. Further Documentation

- [Project scope and roadmap](project-scope-and-roadmap.md)
- [Original SIEM/SOC blueprint (reference)](siem-soc-blueprint.md)
- [Agent Manager Plan](agent-manager-plan.md)
- [IP Tracker / Attack Intelligence Plan](ip-tracker-plan.md)
- [Backend setup and API guide](siem-backend.md)
- [Live attack validation on the Kali VM](live-attack-validation.md) — real-tool test run, results, and limitations
- [Authentication decision: API keys now, SSO/OIDC later](authentication-decision.md)
- [Repository overview](../README.md)
- [Backend developer setup](../backend/README.md)
- [Frontend developer setup and page descriptions](../frontend/README.md)
