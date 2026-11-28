# Change log

## 2026-11-28

### Live attack validation

- Added `docs/live-attack-validation.md`, a detailed record of an end-to-end test run using real Kali tools (Hydra, Gobuster, curl, dig, Nmap, ldapsearch, enum4linux, smbclient) against the isolated SSH lab and the local FastAPI surface.
- Recorded the observed outcome: 42 new alerts across 24 rule IDs and five tactic groups, 9 critical alerts, alert-to-event linkage confirmation, and `pytest` 42 passed.
- Documented limitations explicitly: firewall rules 2001/2002 not exercised live without root/UFW logging, Windows-only rules not exercised without an endpoint agent, manually forwarded host/DNS/AD telemetry, HTTP payloads aimed at the SIEM itself, Docker-gateway source-IP fidelity, encoded-path selector behaviour, alert multiplicity, temporary admin key hygiene, and a pre-existing binary-log persistence observation.
- Linked the new document from `README.md` and `docs/system-overview.md`.

## 2026-11-27

### Windows endpoint collection with Vector

- Added `agents/windows/vector.yaml` to collect Security, Sysmon Operational, Windows PowerShell, and PowerShell Operational events, normalize them with VRL, and send them to the SIEM over HTTP.
- Added source checkpoints and a 256 MB disk-backed sink buffer under `C:\ProgramData\Vector\data` for restart recovery and temporary collector outages.
- Added a Sysmon starter configuration for process creation, file creation, and LSASS process access.
- Added an elevated PowerShell installer that checks SIEM connectivity, installs Vector when needed, configures and validates the agent, secures the API key file, installs the Windows service, and checks for a delivered `whoami` event when Sysmon is available.
- Added Windows installation, operations, and current rule-ID guidance in `agents/windows/README.md`.

### Ingest and Windows normalization

- Extended `POST /api/v1/ingest` (and its `/api/v1/events` alias) to accept a single event object or a non-empty JSON array. Single-event responses retain the existing `stream_id` response; batch responses return `count` and `stream_ids`.
- Added normalization for raw Vector Windows Event Log records and already-remapped Windows events, including authentication, process, file, PowerShell, and SMB event fields.
- Extended the event schema with file details and Windows channel/share fields, and retained forensic `raw_log` content.

### Initial-access detections

- Added rules 4001–4005 for web exploitation, web-shell file creation, and valid-account behavior.
- Added correlation state for successful authentication after repeated failures and raised successful SQL injection responses to critical severity.
- Updated tactic metadata checks and added tests for rule loading, web request/file normalization, initial-access detections, and cross-tactic correlation.

### Verification

- `docker compose exec app pytest`: **42 passed**.
- Parsed the Vector YAML and Sysmon XML successfully. Vector's platform-specific `vector.exe validate` is run by the Windows installer.

### Rule-ID note

Rule numbering in the current repository differs from the requested BloodHound mapping: rule 5001 detects BloodHound/LDAP tooling, and rule 3002 detects SAM hive export. Existing IDs were preserved.
