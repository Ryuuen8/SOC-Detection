# Project Scope and Roadmap

Date: 2026-11-21  
Status: Living document — updated as tactics and validation coverage land

## End goal

Build a **standalone, production-grade SIEM/SOC detection and correlation platform**, modeled after Wazuh and Splunk, and kept separate from the Network Monitoring Tool. The platform ingests multi-source host and network telemetry, evaluates both stateless SigmaHQ rules and stateful Wazuh-style sliding-window correlations, tracks multi-stage attacker kill chains across MITRE ATT&CK tactics, and is continuously validated against real simulated attacks on Kali Linux.

## Guiding constraints

- Standalone system; not a feature of the Network Monitoring Tool.
- Wazuh-inspired host/endpoint telemetry and correlation, Splunk-inspired search and investigation.
- Production-grade target, developed incrementally from a local Docker Compose foundation.
- Continuous validation: every new detection is exercised by automated tests and live Kali attack simulations.

---

## 1. Core Platform Architecture

### Ingestion & API layer

- FastAPI service exposing authenticated endpoints:
  - `POST /api/v1/ingest`
  - `GET /api/v1/events`
  - `GET /api/v1/alerts`
- API key validation and rate limiting.
- Analyst UI can use a separate API key or the optional Keycloak OIDC profile; ingestion continues to use API keys. See [Authentication decision](authentication-decision.md).

### Streaming & stateful engine

- Redis Streams for asynchronous ingestion.
- Redis sorted sets and TTL keys for sliding-window frequency thresholds.
- Cross-tactic correlation state for kill-chain tracking.

### Persistence layer

- PostgreSQL via SQLAlchemy ORM.
- Stores normalized events, alerts, rule UUIDs, MITRE tactic/technique tags, and upstream rule references.

### Hybrid YAML detection engine

- Sigma v2.1+ metadata support.
- Dynamic hot-reloading of YAML rules.
- Sigma value modifiers: `|contains`, `|startswith`, `|endswith`, `|re`, `|all`.
- List-of-values OR matching and negated filters (`not`).
- Stateless single-event triggers (`threshold: 1`) and stateful time-windowed rules.

---

## 2. Multi-Source Log Normalization & Telemetry

| Telemetry class | Sources | Normalized fields / purpose |
|---|---|---|
| Authentication | Linux SSHD (`Failed password`, `Accepted password`), Windows Security 4624 / 4625 | `user.name`, `source.ip`, `event.outcome`, `event.code` |
| Network & firewall | UFW / iptables / nftables blocked packets | `source.ip`, `destination.ip`, `destination.port`, `network.protocol`, anomalous TCP flags NULL, XMAS, SYN+FIN |
| Web & reverse proxy | Nginx, Apache, FastAPI access logs | `http.method`, full `http.path` including query parameters, `http.status_code`, `http.user_agent` |
| DNS | BIND, Unbound, dnsmasq, CoreDNS | DNS query name, query type, response code |
| Host process & AD audit | Linux auditd `EXECVE`, Sysmon Event ID 1 / 10, Windows Security 4769 (Kerberos TGS) and 5140 (SMB share access) | Process name/command line, identity context, target object, `event.code` |

> Field-name note: the current event schema exposes DNS values as `dns.query_name`, `dns.query_type`, and `dns.response_code`. Parser-specific nuances are tracked in [System verification](system-verification.md).

---

## 3. Detection Coverage — MITRE ATT&CK Roadmap

### Completed tactics

| Tactic | ATT&CK ID | Coverage | Rules |
|---|---|---|---|
| 01 — Reconnaissance | TA0043 | Horizontal/vertical port scans, stealth TCP flag probes (NULL / XMAS / SYN+FIN), web directory and vulnerability fuzzing, sensitive endpoint probing, DNS AXFR zone transfers, NXDOMAIN subdomain brute-forcing | 2001–2005 |
| 08 — Credential Access | TA0006 | Single-source brute force, password spraying, distributed credential stuffing, post-brute-force compromise escalation (15/15), `/etc/shadow` and SAM dumps, LSASS memory dumping, shell history / SSH key / cloud config harvesting, Kerberoasting | 1001–1008 |
| 09 — Discovery | TA0007 | Local system/network/account enumeration bursts, BloodHound/SharpHound/LDAP enumeration, SMB network share enumeration | 3001–3003 / 5001 |

### Cross-tactic kill-chain correlation

- **Rule 9001** escalates to **CRITICAL (15/15)** when a single `source.ip` or `host.name` triggers detections across **≥ 2 distinct tactics within 30 minutes**.

### Planned remaining tactics (following Kali Linux MITRE order)

| Tactic | ATT&CK ID | Planned detections |
|---|---|---|
| 03 — Initial Access | TA0001 | Web app exploitation (SQLi, XSS, path traversal, command injection), malicious file uploads / webshells, anomalous first-time logins |
| 04 — Execution | TA0002 | Reverse shells (`bash -i`, `nc -e`, `/dev/tcp`), download cradles (`curl \| bash`), web server processes spawning shells |
| 05 — Persistence | TA0003 | Unauthorized cron jobs, systemd services, SSH `authorized_keys` modifications, local account creation, Windows Scheduled Tasks / Run keys |
| 06 — Privilege Escalation | TA0004 | `sudo` / sudoers abuse, SUID/SGID exploitation, container/Docker escapes, Windows token impersonation |
| 07 — Defense Evasion | TA0005 | Log/history clearing, firewall/auditd/AV tampering, timestomping, command obfuscation |
| 10 — Lateral Movement | TA0008 | Internal SSH pivoting, SMB admin share lateral execution, RDP/WinRM hops |
| 11 — Collection | TA0009 | Archive staging (`tar`/`zip` in `/tmp` or `/dev/shm`), bulk database dumps (`pg_dump`/`mysqldump`) |
| 12 — Command and Control | TA0011 | Periodic HTTP/DNS beaconing, non-standard port callbacks, DNS tunneling, reverse proxy/tunnel tools |
| 13 — Exfiltration | TA0010 | High-volume outbound transfer spikes, `scp`/`rsync`/`curl -T` uploads, DNS/ICMP exfiltration |
| 14 — Impact | TA0040 | Ransomware mass file modification, backup/shadow copy deletion, service shutdowns, resource exhaustion |

---

## 4. SOC Investigation, Forensics & Continuous Validation

### 15 — Forensics & SOC workflows

- Raw log timeline reconstruction.
- Process tree / session tracing.
- Alert-to-event pivoting.
- IOC search across PostgreSQL.

### Automated and live attack validation

- `pytest` integration suites for ingestion, decoding, correlation, and API behavior.
- Live Kali Linux red-team simulations using `hydra`, `nmap`, `dirb`/`ffuf`, `dnsmap`, `sqlmap`, and `ldapsearch`.
- Each simulation verifies end-to-end ingestion, alerting, and endpoint security behavior.

---

## Relationship to the current implementation

- The core architecture, completed-tactic rules, and automated validation suites are implemented; the backend suite currently reports **121 passing tests** (2 skipped).
- API keys remain the machine and single-operator credential; optional Keycloak OIDC RBAC is available for interactive SOC users when enabled. See [Authentication decision](authentication-decision.md).
- Detailed implementation coverage and any parser/rule nuances are recorded in [System verification](system-verification.md).
- Tactics listed under "Planned remaining tactics" are roadmap items, not yet implemented.

## Next milestones

1. Resolve any remaining nuances listed in the verification report.
2. Add agent key lifecycle commands (`list-keys`, `revoke-key`, `rotate-key`) as Phase 0 of the [Agent Manager Plan](agent-manager-plan.md).
3. Build the Wazuh-inspired agent registry, enrollment, heartbeat/status, and UI (Agent Manager Plan Phases 1–2).
4. ✅ Complete [IP Tracker Stage 1](ip-tracker-plan.md) (foundations and passive enrichment); hold for explicit review before any Stage 2 go/no-go.
5. Implement the next tactic group (Initial Access and Execution) with matching Kali simulations.
6. Expand live validation coverage as new rules land.
7. ✅ Introduce the optional Keycloak/SSO profile for shared SOC access while preserving API-key-only startup and collector authentication.
