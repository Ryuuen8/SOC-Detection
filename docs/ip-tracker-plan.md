# IP Tracker / Attack Intelligence Plan

Date: 2026-11-21  
Status: Sequential, stage-gated roadmap — **Stage 1 foundations and passive enrichment are implemented and awaiting review**. Later stages remain queued and require an explicit go/no-go decision.
Scope: passive IP enrichment, attack-path tracking, threat-intel map UI, and strictly gated active traceroute.

## 1. Goal

Extend the SIEM with an "IP tracker" that answers four questions:

1. **Who/where is this IP?** — geo, ASN, ownership, reputation.
2. **What has this IP done here?** — pivot across events, alerts, users, hosts, and MITRE tactics.
3. **Where are attacks coming from?** — map/heatmap of alert sources.
4. **What path does this IP take on our network?** — active traceroute, only on authorized networks.

The first three are passive and safe by default. The fourth is optional, disabled by default, and restricted to networks you are permitted to test.

## How this roadmap works

- Stages are executed **one at a time, in order**. Start with **Stage 1 only**.
- Do not begin a later stage until the current one passes its exit criteria and a **go/no-go decision** is made.
- Each stage ends with a review gate: demo the result, confirm it is actually needed, then approve, defer, or stop.
- A later stage can be skipped or dropped. It does not have to be built just because it is listed.
- Later stages depend on earlier ones: Stage 2 uses Stage 1's enrichment model, Stage 3 uses existing event/alert data, and Stage 4 requires the authorization controls below.
- The "Current stage" marker in Section 10 is updated when a gate is passed.

## 2. Library stack

### Backend

| Purpose | Library | Notes |
|---|---|---|
| Offline geo/ASN | `geoip2`, `maxminddb` | MaxMind GeoLite2 City + ASN. Free license key required; mount DB or download at build time. |
| Offline ASN only | `pyasn` + CAIDA data | Alternative if only ASN/origin is needed. |
| API geo/ASN | `ipinfo` or `httpx` + `ip-api.com` | Cache aggressively; per-request cost/rate limits. |
| Reputation | `abuseipdb`, `greynoise`, `vt-py`, `OTXv2`, `pymisp`, `shodan` | Pull only what you use; keep provider responses scoped. |
| WHOIS / RDAP | `ipwhois` (RDAP-first), `python-whois` | Ownership/netblock context. |
| Reverse DNS | `dnspython` | Already present in the backend environment. |
| IP/CIDR math | stdlib `ipaddress`, optional `netaddr` | Reuse for allowlists and authorization checks. |
| Retry/backoff | `tenacity` | Protect against provider timeouts/rate limits. |
| Async HTTP | `httpx` | Already a backend dependency. |
| Graph analysis (optional) | `networkx` | Build IP/user/host/tactic graphs and shortest paths. |
| Active traceroute | `scapy` (or external `scamper`) | Requires `CAP_NET_RAW`/root. Isolate in a separate worker/container. |

### Frontend

| Purpose | Library | Notes |
|---|---|---|
| Map | `react-leaflet` + `leaflet` + OpenStreetMap tiles | Easy world map; include attribution and respect tile policy. |
| Alternative map | `maplibre-gl` | Better vector styling if you need heavier visualization. |
| Graph/timeline | `@xyflow/react` or `vis-network` | Phase 3; start with a plain timeline table. |
| Flags / country display | `country-flag-icons` or ISO-code → emoji helper | Lightweight. |

## 3. Architecture

```
Alert / API request
        |
        v
  Enrichment service  ---- Redis cache (TTL)
        |                    |
        |                    v
        |              Provider adapters
        |         (MaxMind / AbuseIPDB / OTX / RDAP / rDNS)
        v
  PostgreSQL: ip_enrichment
        |
        v
  Investigation API  --- events, alerts, users, hosts, tactics
        |
        v
  React UI: badges, map, timeline, graph
```

Active traceroute is a separate pipeline:

```
POST /api/v1/traceroute  ->  Redis Stream traceroute_jobs
        ->  privileged traceroute worker (scapy)
        ->  PostgreSQL: traceroute_runs
        ->  GET /api/v1/traceroute/{id}
```

## 4. Data model additions

### `IpEnrichmentRow`

| Column | Purpose |
|---|---|
| `ip` (PK) | Normalized IP string |
| `country_code`, `country_name`, `city` | Geo |
| `latitude`, `longitude` | Map coordinates |
| `asn`, `as_org`, `isp` | Network ownership |
| `abuse_score`, `reputation_label` | Reputation summary |
| `whois_org`, `rdap_data` JSON | Ownership detail |
| `reverse_dns` | PTR result |
| `provider_data` JSON | Raw provider responses |
| `fetched_at`, `expires_at` | Cache freshness |

### `TracerouteRunRow`

| Column | Purpose |
|---|---|
| `run_id` (PK) | UUID |
| `target_ip`, `target_hostname` | Target |
| `status` | `queued`, `running`, `complete`, `failed`, `denied` |
| `hops` JSON | `[{ttl, ip, rtt_ms, hostname}]` |
| `requested_by`, `created_at`, `completed_at` | Audit |
| `authorized` | Result of allowlist check |

Attack-path views are computed from existing `NormalizedEventRow` and `AlertRow` data; no new table is required in Phase 2.

## 5. API surface

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/intel/ip/{ip}` | Analyst | Return cached/fetched enrichment for an IP |
| `GET` | `/api/v1/intel/iocs` | Analyst | List loaded IP indicators |
| `POST` | `/api/v1/intel/iocs` | Admin | Add an IP indicator to the local Redis IOC set |
| `DELETE` | `/api/v1/intel/iocs/{ip}` | Admin | Remove a local Redis IOC |
| `POST` | `/api/v1/intel/ip/{ip}/refresh` | Admin | Force provider refresh |
| `GET` | `/api/v1/intel/map` | Analyst | Geo points from alert source IPs with coordinates |
| `GET` | `/api/v1/investigate/ip/{ip}` | Analyst | Timeline of events/alerts/users/hosts/tactics for an IP |
| `GET` | `/api/v1/investigate/graph?ip=...` | Analyst | Nodes/edges for graph view (Phase 3) |
| `POST` | `/api/v1/traceroute` | Admin | Queue an authorized traceroute |
| `GET` | `/api/v1/traceroute/{run_id}` | Analyst | Fetch traceroute result |

## 6. Passive IP enrichment

### Provider design

Create `app/enrichment/` with a common interface:

```python
class IpProvider(Protocol):
    name: str
    ttl_seconds: int
    async def enrich(self, ip: str) -> dict[str, Any]: ...
```

Providers:

1. **MaxMind (offline, primary)** — country, city, coordinates, ASN, organization. No network call; fast and cheap.
2. **Reverse DNS (offline/network)** — `dnspython` PTR lookup with short timeout.
3. **RDAP/WHOIS** — `ipwhois`, cached long-term because ownership changes rarely.
4. **Reputation** — AbuseIPDB first, then optional GreyNoise/VirusTotal/OTX behind env flags.
5. **Optional API geo fallback** — `ipinfo`/`ip-api.com` only if MaxMind DB is unavailable.

### Caching and persistence

- Redis key: `siem:enrich:ip:<ip>` with per-provider TTLs (geo 24h, RDAP 7d, reputation 1–6h).
- PostgreSQL stores the last successful snapshot so the UI still has data after cache expiry.
- Fail-open: provider failures never fail the event/alert request; return `partial` status with which providers succeeded.
- Provider API keys go in environment variables only: `MAXMIND_LICENSE_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `VT_API_KEY`, `GREENOISE_API_KEY`, `IPINFO_TOKEN`.

### Where enrichment runs

- **Trigger on alerts**, not every raw event. Alert volume is lower and analyst value is higher.
- Use a Redis Stream `stream:enrichment_jobs` and a worker so the ingest path stays fast.
- Also allow on-demand refresh from the UI/API.

## 7. Attack-path tracker

### Phase 2 (timeline first)

`GET /api/v1/investigate/ip/{ip}` returns:

- all normalized events with that `source.ip`,
- all alerts with that `source.ip`,
- distinct `user.name` and `host.name` seen with the IP,
- ordered MITRE tactic sequence with timestamps,
- first/last activity and time gaps,
- links to rule IDs and matched event IDs.

This is implemented with existing SQL filters on `NormalizedEventRow` and `AlertRow`; no new index beyond the existing `source_ip` indexes should be needed initially.

### Phase 3 (graph)

Add `networkx` to build an in-memory graph:

- nodes: IP, user, host, alert, tactic;
- edges: "sent event from", "logged in as", "triggered", "followed tactic";
- output: nodes/edges JSON for `@xyflow/react` or `vis-network`;
- highlight the reconstructed kill chain and rule 9001 correlations.

## 8. Threat-intel map UI

- New **IP Intelligence** page with:
  - IP search box,
  - enrichment card (country, ASN, abuse score, PTR, RDAP),
  - world map of alert source IPs,
  - click a map marker → timeline for that IP.
- Alert cards show a small geo/ASN/reputation strip.
- `GET /api/v1/intel/map` returns `{ip, lat, lon, alert_count, max_severity, last_seen}`.
- Deduplicate by IP and cluster by country/city to avoid thousands of markers.
- Include OpenStreetMap attribution and respect tile usage limits.

## 9. Active traceroute (restricted)

This is the only risky capability and is **disabled by default**.

### Controls

| Control | Setting |
|---|---|
| Global switch | `ACTIVE_TRACEROUTE_ENABLED=false` by default |
| Authorization | `TRACEROUTE_ALLOWED_CIDRS` — e.g. `10.0.0.0/8,192.168.0.0/16,172.16.0.0/12,127.0.0.1/32` |
| Default behavior | Public IPs are denied unless explicitly added to the allowlist with documented authorization |
| Auth | Admin key/role only |
| Isolation | Separate worker container with `CAP_NET_RAW`; no public exposure |
| Audit | Every request records requester, target, decision, and result |

### Implementation

- `scapy` sends ICMP/UDP probes with increasing TTL and records responding hop IP/RTT.
- Never run from the main API process.
- Store results in `TracerouteRunRow`; return `denied` immediately if the target is outside the allowlist.
- Rate-limit requests per admin key.
- Tests use `127.0.0.1` and a mocked packet sender; no external targets.

> Active probing of systems you do not own or have permission to test can be illegal and is outside the intended use of this project.

## 10. Stage-gated roadmap

**Current stage: Stage 1 — Foundations & passive enrichment (implemented; review gate pending).** No later-stage functionality has been started.

| Stage | Name | Scope | Exit criteria | Gate to next stage |
|---|---|---|---|---|
| **1** | Foundations & passive enrichment | RFC1918/special IP classification; optional local GeoLite2 city/ASN with Redis TTL cache; Redis IOC feeds/import CLI; event and alert enrichment; Rule 9201; RBAC-protected intel and IOC endpoints; analyst UI cards | Query an IP → passive classification, optional offline geo/ASN, IOC details, and internal event/alert sightings; regressions pass | Review the Stage 1 result before an explicit go/no-go for Stage 2. |
| **2** | Reputation & map UI | AbuseIPDB/RDAP providers, `GET /intel/map`, React map page, alert geo/ASN badges | Map shows deduplicated alert sources; badges visible on alerts | Do we need cross-event investigation? If no, stop. |
| **3** | Attack-path tracker | `GET /investigate/ip`, timeline UI, pivot to events/alerts; then `networkx` graph as sub-step 3b | Analyst can reconstruct an IP's events, alerts, and tactic sequence; graph renders if 3b is approved | Do we need active path discovery? Only proceed with documented authorization. |
| **4** | Active traceroute | Gated `scapy` worker, CIDR allowlist, admin-only API, `TracerouteRunRow`, results UI | Public targets denied by default; authorized targets audited; tests use loopback/mocks | Optional hardening only if scale/cost requires it. |
| **5** | Hardening & scale (as needed) | Circuit breakers, provider cost controls, retention, RBAC with SSO | No unbounded API spend; providers fail gracefully | End of roadmap. |

Notes:

- **Stage 3 is two small steps:** 3a timeline first, 3b graph only if the timeline is not enough.
- **Stage 4 is optional** and is never started without written authorization for the target networks.
- Passing a gate means "decide whether to continue", not "automatically continue".

## 11. Testing strategy

- **Unit:** provider parsing with recorded fixtures, TTL/cache behavior, allowlist authorization, status transitions.
- **Integration:** alert created → enrichment job → cached result → API returns geo; investigation timeline contains linked events/alerts.
- **Frontend:** production build must pass; map and timeline components added without breaking existing pages.
- **Traceroute:** mocked `scapy` sender; only loopback targets in integration tests.
- **Regression:** existing backend suite must remain green (currently 34 tests).

## 12. Out of scope for now

- Automatic blocking or firewall changes based on reputation.
- Paid provider tiers without explicit configuration.
- Passive DNS/full threat-intel feeds.
- Manager-to-agent tasking beyond the existing response channel.
- Any active probing of public/internet IPs by default.

## 13. Relationship to other plans

- Enrichment complements the [Agent Manager Plan](agent-manager-plan.md): agent identity answers "which sensor saw this"; IP intelligence answers "who is the source".
- Map/timeline belong to the Forensics & SOC Workflows item in the [Project Scope and Roadmap](project-scope-and-roadmap.md).
- API keys remain available; optional Keycloak OIDC roles now protect interactive SOC access (see [Authentication decision](authentication-decision.md)).
