# SIEM/SOC Platform Blueprint & Detection Engineering Roadmap

## 1. End Goal & System Vision

Build a standalone, production-grade **SIEM/SOC detection and correlation platform** (modeled after Wazuh and Splunk) that ingests multi-source host and network telemetry, evaluates both **stateless SigmaHQ rules** and **stateful Wazuh-style sliding-window correlations**, tracks multi-stage attacker kill chains across MITRE ATT&CK tactics, and is continuously validated against simulated attacks on Kali Linux.

## 2. Core Platform Architecture

* **Ingestion & API Layer:** FastAPI service exposing authenticated endpoints (`/api/v1/ingest`, `/api/v1/events`, `/api/v1/alerts`) protected by API key validation (`X-API-Key` / Bearer token) and rate limiting (`INGEST_RATE_LIMIT_PER_MIN`).

* **Event Streaming & Stateful Engine:** Redis Streams for durable asynchronous ingestion, paired with Redis sorted sets and TTL keys for sliding-window frequency thresholds and cross-tactic correlation.

* **Persistent Storage:** PostgreSQL (via SQLAlchemy ORM) storing normalized events, alerts, rule UUIDs, MITRE tactic/technique tags, and upstream rule references.

* **Hybrid YAML Detection Engine:**

  * Conforms to **Sigma v2.1+** metadata (`id`, `rule_number`, `status`, `references`, `logsource`, `detection`, `falsepositives`, `level`, `tags`).

  * Supports dynamic hot-reloading via Docker bind mounts.

  * Supports Sigma value modifiers (`|contains`, `|startswith`, `|endswith`, `|re`, `|all`), list-of-values `OR` matching, and negated filters (`not`).

  * Evaluates **stateless single-event rules** (`threshold: 1`, bypassing Redis counters) alongside **stateful time-windowed rules** (`threshold > 1` with `timeframe`).

## 3. Multi-Source Log Normalization & Telemetry

* **Authentication Logs:** Linux SSHD (`Failed password`, `Accepted password`) and Windows Security Event IDs (`4624`, `4625`).

* **Network & Firewall Logs:** UFW / `iptables` / `nftables` blocked packets (`source.ip`, `destination.ip`, `destination.port`, `network.protocol`, and anomalous TCP flags `NULL`, `XMAS`, `SYN+FIN`).

* **Web & Reverse Proxy Logs:** Nginx, Apache, and FastAPI access telemetry (`http.method`, full `http.path` + query parameters, `http.status_code`, `http.user_agent`).

* **DNS Query Logs:** `BIND`, `Unbound`, `dnsmasq`, and CoreDNS logs (`dns.question.name`, `dns.question.type`, `dns.response_code`).

* **Host Process & Active Directory Audit Logs:** Linux `auditd` (`EXECVE`), Sysmon (`Event ID 1`, `Event ID 10`), and Windows Security (`Event ID 4769` Kerberos TGS, `Event ID 5140` SMB share access).

## 4. Implemented Detection Rulesets (Grounded in SigmaHQ, Wazuh & MITRE ATT&CK)

### A. 01 - Reconnaissance (`TA0043` — `rules/reconnaissance.yml`)

* **Rule 2001 — Horizontal / Vertical Network Port Scan (`T1046`):** Stateful detection on $\ge 15$ blocked network events from one `source.ip` across $\ge 10$ distinct ports or $\ge 5$ distinct destination IPs within `60s` (`high`).

* **Rule 2002 — Stealth / Malformed TCP Flag Probe (`T1046`):** Stateless (`threshold: 1`, `high`) detection on `NULL`, `XMAS`, or `SYN+FIN` TCP scans.

* **Rule 2003 — Web Directory & Vulnerability Enumeration (`T1595.002` / `T1595.003`):** Stateful detection on $\ge 25$ HTTP `403`/`404` responses across $\ge 15$ distinct paths from one `source.ip` within `60s` (`medium`).

* **Rule 2004 — Sensitive File & Admin Endpoint Probing (`T1595.003`):** Stateful detection on $\ge 3$ requests to sensitive endpoints (`/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin`, `/actuator/env`, `/swagger.json`) from one `source.ip` within `120s` (`high`).

* **Rule 2005 — DNS Zone Transfer (`AXFR`) & Subdomain Brute-Force (`T1590.002`):** Stateless (`high`) detection on `AXFR` zone transfer queries and stateful (`medium`) detection on $\ge 20$ `NXDOMAIN` responses within `60s`.

### B. 08 - Credential Access (`TA0006` — `rules/credential_access.yml`)

* **Rules 1001–1003 — Brute Force, Password Spraying & Distributed Credential Stuffing (`T1110.001`, `T1110.003`, `T1110.004`):** Stateful sliding-window detections for single-source bursts ($\ge 5$ in `60s`), multi-user password spraying ($\ge 10$ across $\ge 3$ users in `300s`), and multi-IP credential stuffing ($\ge 15$ across $\ge 4$ IPs in `180s`).

* **Rule 1004 — Brute Force Followed by Compromise (`T1110`):** Escalates to `CRITICAL` (`15/15`) when a successful login (`event.outcome = "success"`) matches a `source.ip` or `user.name` that triggered a brute-force rule within `900s`.

* **Rule 1005 — OS Credential Dumping: `/etc/shadow` & SAM/Registry Extraction (`T1003.002`, `T1003.008`):** Stateless (`threshold: 1`, `critical`) detection on commands accessing `/etc/shadow`, `unshadow`, or `reg save hklm\sam` / `hklm\system`.

* **Rule 1006 — LSASS Process Memory Credential Dumping (`T1003.001`):** Stateless (`critical`) detection on Sysmon `Event ID 10` suspicious `GrantedAccess` masks targeting `lsass.exe` or command-line dumps (`comsvcs.dll, MiniDump`, `procdump`, `sekurlsa::logonpasswords`).

* **Rule 1007 — Unsecured Credentials in Files, Shell History & Cloud Configs (`T1552.001`, `T1552.003`, `T1552.004`):** Stateless (`high`) detection on commands reading `.bash_history`, `.zsh_history`, `/.ssh/id_rsa`, `/.aws/credentials`, or grepping for `password`.

* **Rule 1008 — Active Directory Kerberoasting (`T1558.003`):** Stateful detection on $\ge 3$ Windows `Event ID 4769` RC4 (`0x17`) TGS requests for non-machine accounts within `60s` (`high`).

### C. 09 - Discovery (`TA0007` — `rules/discovery.yml`)

* **Rule 3001 — Local System, Network & Account Discovery Burst (`T1082`, `T1016`, `T1087.001`):** Stateful detection on $\ge 4$ distinct local enumeration commands (`whoami`, `id`, `uname`, `ip addr`, `ss`, `netstat`, `arp`, `cat /etc/passwd`, `systeminfo`, `net user`) executed by one user on one host within `120s` (`medium`).

* **Rule 3002 / Rule 5001 — BloodHound & Active Directory / LDAP Enumeration (`T1087.002`, `T1069.002`):** Stateless (`threshold: 1`, `11/15` severity) detection on `bloodhound`, `sharphound`, `invoke-bloodhound`, `ldapsearch`, `nltest`, `dsquery`, and Domain Admin group enumeration.

* **Rule 3003 — Network Share Enumeration (`T1135`):** Stateless (`medium`) detection on `net view`, `net share`, `smbclient -L`, and `enum4linux`, plus stateful (`high`) detection on $\ge 5$ Windows `Event ID 5140` share access events within `60s`.

### D. Cross-Tactic Kill-Chain Correlation

* **Rule 9001 — Multi-Tactic Kill-Chain Escalation:** Stateful Redis tracker (`1800s` / 30-minute window) that escalates to `CRITICAL` (`15/15`) whenever a single `source.ip` or `host.name` triggers alerts across $\ge 2$ distinct MITRE tactics (`reconnaissance` $\rightarrow$ `credential-access` $\rightarrow$ `discovery`).

## 5. Remaining MITRE ATT&CK Roadmap (Kali Menu Order)

| Kali Menu Category | MITRE ID | Planned SIEM Detection Scope | 
| ----- | ----- | ----- | 
| **02 - Resource Development** | `TA0042` | *Skip / Minimal* (occurs externally on attacker infrastructure prior to touching target logs). | 
| **03 - Initial Access** | `TA0001` | Web app exploits (SQLi, XSS, path traversal, command injection), malicious file uploads/webshells, anomalous first-time logins (`T1190`, `T1078`). | 
| **04 - Execution** | `TA0002` | Reverse shells (`bash -i`, `nc -e`, `/dev/tcp`), encoded PowerShell/bash download cradles (`curl | bash`), web server child shells (`T1059`). | 
| **05 - Persistence** | `TA0003` | Unauthorized `cron` jobs, `systemd` services, SSH `authorized_keys` tampering, local account creation, Windows Scheduled Tasks / Run keys (`T1053`, `T1098`, `T1136`). | 
| **06 - Privilege Escalation** | `TA0004` | `sudo` / `sudoers` abuse, SUID/SGID binary abuse, container/Docker escapes, Windows token impersonation (`T1548`, `T1068`). | 
| **07 - Defense Evasion** | `TA0005` | Log/history clearing (`rm -rf /var/log/*`, `history -c`), disabling `ufw`/`auditd`/Defender, timestomping, command obfuscation (`T1070`, `T1562`, `T1027`). | 
| **10 - Lateral Movement** | `TA0008` | Internal SSH pivoting, SMB admin share lateral execution (`PsExec`/`smbexec`/`wmiexec`), RDP/WinRM hops (`T1021`). | 
| **11 - Collection** | `TA0009` | Archive staging (`tar`/`zip` in `/tmp` or `/dev/shm`) and bulk database dumps (`pg_dump`/`mysqldump`) (`T1560`, `T1074`). | 
| **12 - Command and Control** | `TA0011` | Periodic HTTP/DNS beaconing intervals, non-standard port callbacks, DNS tunneling, reverse proxy/tunnel tools (`T1071`, `T1572`). | 
| **13 - Exfiltration** | `TA0010` | High-volume outbound data transfer spikes, `scp`/`rsync`/`curl -T` uploads, ICMP/DNS exfiltration (`T1041`, `T1048`). | 
| **14 - Impact** | `TA0040` | Ransomware mass file modification bursts, shadow copy/backup deletion (`vssadmin`, `rm -rf`), service shutdowns, resource exhaustion (`T1486`, `T1490`, `T1489`). | 
| **15 - Forensics** | — | Platform SOC investigation features: raw log timeline reconstruction, process tree viewer, alert-to-event pivoting, and IOC search. | 

## 6. Endpoint Log Collection Strategy (Windows & Linux)

### Phase 1: Immediate Ingestion via Fluent Bit (or Vector)

* **Windows:** Install **Sysmon** (with SwiftOnSecurity config) + **Fluent Bit** (`winevtlog` input plugin reading `Security`, `Microsoft-Windows-Sysmon/Operational`, and `Windows PowerShell`) forwarding JSON lines directly to `http://<SIEM_IP>:8000/api/v1/ingest` with `X-API-Key`.

* **Linux:** Forward `journalctl` (`ssh`, `UFW BLOCK`, `auditd`) via Fluent Bit or shell/syslog forwarders to `/api/v1/ingest`.

### Phase 2: Custom Lightweight Collector Agent (Future Build)

* **Recommended Languages:** **Go** (cross-compiles to static single binaries for Windows/Linux), **Rust**, or **C# (.NET Native AOT)**.

* **Core Agent Architecture:**

  1. **Input Readers:** Linux file tailing (`inotify` + byte-offset tracking) and Windows Event Log API subscription (`EvtSubscribe` + XML bookmark cursors).

  2. **Batching & Compression:** Group events in memory (e.g., flush every `100` events or `1s`) and POST `gzip`-compressed JSON batches (`POST /api/v1/ingest/batch`).

  3. **Store-and-Forward Disk Buffer:** Persist unsent batches to a local SQLite or append-only queue file during collector downtime with exponential backoff retries.

  4. **Metadata Enrichment & Heartbeats:** Attach `host.name`, `host.os`, agent version, and IP address automatically, plus send periodic heartbeats (`POST /api/v1/agents/heartbeat`) for online/offline asset tracking.

  5. **Native Service Wrapper:** Run as a `systemd` unit on Linux and a Windows Service (`sc.exe create`) on Windows.

## 7. Adversary Emulation & Automated Attack Validation Strategy

### A. Atomic Red Team (1-to-1 Technique Validation)

* **Overview:** Red Canary's open-source library (`github.com/redcanaryco/atomic-red-team`) of self-contained YAML attack tests mapped directly to MITRE ATT&CK technique IDs (`TXXXX`), complete with platform executors (`bash`, `sh`, `powershell`) and built-in cleanup commands.

* **Workflow for New Rules:** Pair every new SigmaHQ/Wazuh rule directly with its corresponding Atomic Red Team test (`atomic-operator run --techniques TXXXX --cleanup` or direct shell execution from `atomics/TXXXX/TXXXX.yaml`) to validate end-to-end log capture, normalization, and alerting without leaving persistent artifacts on the Kali host.

### B. Autonomous AI Red-Teaming & Emulation Engines

* **MITRE Caldera:** Open-source adversary emulation platform deploying a lightweight agent (`Sandcat`) to execute multi-step MITRE ATT&CK chains autonomously.

* **PentestGPT / CAI (Cybersecurity AI) / Nebula / ShellGPT (`sgpt`):** Open-source LLM-driven pentesting CLI tools (run locally and free via **Ollama** with `qwen2.5-coder:7b` or `llama3.1:8b`) that chain standard Kali utilities (`nmap`, `hydra`, `sqlmap`, `ffuf`) to test multi-tactic correlation (`Rule 9001`).

* **Lab Isolation Guardrail:** Restrict all autonomous/AI attack targets strictly to local loopback (`127.0.0.1`), host-only lab VMs, or isolated Docker networks.