# System Verification Against Specification

Date: 2026-11-21 (updated after implementing all six audit gaps)

## Verification result

**All six audit gaps are resolved.** The running Compose stack passes the full backend suite (`docker compose exec -T app pytest -q` → **34 passed in 7.73s**; initial audit run was 29 passed). Decoder and HTTP behavior were additionally probed inside the app container. The overall target and remaining MITRE roadmap are tracked in [Project scope and roadmap](project-scope-and-roadmap.md).

## Coverage against the specification

| Area | Status | Evidence / notes |
|---|---|---|
| FastAPI collector `/api/v1/ingest`, `/api/v1/events`, `/api/v1/alerts` | OK | `backend/app/api/main.py:174-205` |
| API-key auth (`X-API-Key` / Bearer) + rate limiting | OK | `backend/app/core/security.py:27-61`; `INGEST_RATE_LIMIT_PER_MIN` with `RATE_LIMIT_PER_MINUTE` as a legacy alias. All HTTP endpoints except `GET /api/v1/health` require a key (`api/main.py:194,209`). |
| Redis Streams + sorted sets / TTL correlation state | OK | `workers/stream_worker.py`, `engine/correlator.py`; AOF enabled in `docker-compose.yml:34` |
| PostgreSQL via SQLAlchemy; events, alerts, tags, rule UUIDs, references | OK | `alerts/store.py:35-82`, `docker-compose.yml:12,43-50` |
| YAML rule engine, Sigma metadata, hot reload via bind mount, modifiers, OR lists, `not`, `threshold: 1`, sliding windows | OK | `engine/registry.py`, `engine/correlator.py`, `docker-compose.yml:9` |
| Docker Compose on Kali + UFW/iptables logging + Syslog/API forwarding | Partial | Parsing of `[UFW BLOCK]` works; **no host-hardening / UFW setup code** exists in the repo. Docs list this as out of scope (`docs/system-overview.md:201-205`). |

### Decoders

| Source | Status | Notes |
|---|---|---|
| SSH `Failed password` | OK | `normalizer/decoders.py:13` |
| SSH `Accepted password` | OK | `normalizer/decoders.py:14,17-22,291-296`; decodes to `event.outcome=success`, `event.action=ssh_login_success` with source IP and user, so Syslog successes can feed rule 1004 |
| Windows 4624 / 4625 | OK | `decoders.py:137-139` (XML and JSON verified) |
| Sysmon 1 / 10 | OK | `decoders.py:150-152` (verified with valid JSON payloads) |
| 4769 TGS / 5140 SMB | OK | `decoders.py:140-149` |
| UFW / iptables / nftables-style `SRC=… DPT=…` | OK | `decoders.py:31-72`; native `nft` syntax (e.g. `ip saddr …`) is not parsed |
| Nginx / Apache | OK | `decoders.py:23,252-256` |
| FastAPI access telemetry | OK | `api/main.py:143-166`; all responses become `http_access` web events with full path/query, status, and user agent |
| BIND / Unbound / dnsmasq | OK | `decoders.py:26-28,247-251` |
| CoreDNS | OK | `decoders.py:37,261-265`; CoreDNS `log` plugin format maps source IP, query name/type, and response code |
| auditd EXECVE | OK | `decoders.py:75-98` |

### Credential Access rules 1001–1004 (`rules/credential_access.yml`)

| Rule | Status | Implementation |
|---|---|---|
| **1001** — >=5 failures / 60s | OK | `credential_access.yml:2-38`; groups by `source.ip` **and** `host.name` (stricter than "single source" alone) |
| **1002** — >=10 failures / >=3 users / 300s | OK | `credential_access.yml:230-267`; `distinct_field: user.name`, `distinct_threshold: 3` |
| **1003** — >=15 failures / >=4 IPs / 180s | OK | `credential_access.yml:268-306`; `group_mode: any`, `distinct_field: source.ip`, `distinct_threshold: 4` |
| **1004** — success after brute force within 900s, severity 15 | OK | `credential_access.yml:307-343`, `correlator.py:184-196`. Only rules 1001–1003 prime the `siem:recent:*` sets consumed by rule 1004; the 900s TTL and CRITICAL severity remain unchanged. |

Tests explicitly confirm 1001, 1002, 1003, and 1004 (severity 15) in `test_siem_bruteforce.py` and `test_mitre_tactics_suite.py`.

## Resolved gaps (1–6)

1. **Rule 1004 precision** — `Correlator._recent_keys()` writes `siem:recent:*` only when the firing rule is in `RECENT_PRIMING_RULE_IDS` (`1001`, `1002`, `1003`); the same constant now drives the recon-to-brute-force chain check. Regression test: `test_success_correlation_only_primed_by_brute_force_rules`.
2. **Linux `Accepted password` decoder** — added `_SSH_SUCCESS` and a shared `_SSH_PATTERNS` table covering password, public-key, and keyboard-interactive successes with their outcome/action. Regression test: `test_accepted_password_syslog_decodes_success`.
3. **Env var name** — `INGEST_RATE_LIMIT_PER_MIN` is now the documented name in code, Compose, and both `.env.example` files; `RATE_LIMIT_PER_MINUTE` is still accepted as a fallback via `security._rate_limit_per_minute()`. Regression test: `test_rate_limit_env_name_precedence_and_legacy_alias`; Compose interpolation verified for both names.
4. **Auth on read endpoints** — `GET /api/v1/alerts` and `GET /api/v1/rules` now use `Depends(authenticate)`; `GET /api/v1/health` remains intentionally open for liveness checks. The analyst UI already sends the saved key via `X-API-Key`. Regression test: `test_alerts_and_rules_require_api_key`.
5. **CoreDNS decoder** — added `_CORE_DNS_QUERY` for the CoreDNS `log` plugin format, mapping source IP, query name/type, and response code. Regression assertion in `test_windows_dns_audit_and_access_decoders`.
6. **FastAPI access telemetry** — the HTTP middleware now emits an access event for every response, with `http.path` including the query string and `http.user_agent`, and success/failure derived from the status code. Regression tests: `test_http_access_telemetry_records_query_string_and_statuses` and the updated stream assertion in `test_ingestion_auth_rate_limit_and_admin_reload_endpoint`.

## Scope notes (not audit gaps)

- Host hardening (UFW/iptables configuration on Kali) is still outside the repository; the stack parses firewall logs but does not install or configure firewall rules.
- Syslog remains unauthenticated and should be restricted to trusted network sources.
- The frontend exposes a global analyst API-key control in the top bar; saving or clearing a key immediately reloads the overview, alerts, detections, investigations, and event-search views. The Events page retains a duplicate key form bound to the same shared state.
- API keys remain the only HTTP authentication mechanism for this development stage. Keycloak/SSO was evaluated and deferred; see [Authentication decision](authentication-decision.md).
- There is no agent registry/enrollment/last-seen tracking yet; the planned Wazuh-inspired capability is described in the [Agent Manager Plan](agent-manager-plan.md).
- The [IP Tracker Plan](ip-tracker-plan.md) is a stage-gated roadmap: Stage 1 (passive enrichment foundations) is next; attack-path tracking, map UI, and gated active traceroute are queued behind go/no-go decisions and are not implemented yet.
