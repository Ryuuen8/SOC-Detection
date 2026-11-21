# Agent Manager Plan

Date: 2026-11-21  
Status: Roadmap — not yet implemented  
End goal: a Wazuh-inspired agent manager for this platform: enrollment, identity, key lifecycle, heartbeat/last-seen, status, inventory, groups, and eventually configuration and active response.

## 1. Why this is needed

The current system authenticates telemetry with API keys and records `agent_id` / `source_name` on each key and in each ingested raw envelope, but it has **no agent registry**:

- no `agents` table,
- no enrollment flow,
- no heartbeat or `last_seen`,
- no online/disconnected status,
- no inventory (hostname, OS, version),
- no groups or labels,
- no key rotation/revocation CLI.

The Data sources page therefore only documents collector endpoints and shows backend API health — it cannot tell you whether a sensor is alive.

## 2. Current baseline

| Existing piece | Where | What it gives us |
|---|---|---|
| `ApiKeyRow` | `backend/app/alerts/store.py:25-32` | `key_hash`, `agent_id`, `source_name`, `is_active`, `is_admin`, `created_at` |
| Ingest envelope | `backend/app/api/main.py:183` | `agent_id`, `source_name`, `peer_ip` on every accepted HTTP event |
| `create-key` CLI | `backend/app/cli.py:12-24` | Creates a key with an agent label; prints it once |
| Rate limiting | `backend/app/core/security.py:42-66` | Per-key + client-IP sliding window |
| Sources page | `frontend/src/features/sources/Sources.jsx` | Collector docs and backend health only |

Important: `agent_id` today is **credential metadata**, not a managed agent identity.

## 3. Target capabilities (Wazuh-inspired, adapted)

| Capability | Wazuh equivalent | Target in this platform |
|---|---|---|
| Enrollment | `authd` registration service | Admin-only enrollment endpoint / CLI that creates an agent and its first key |
| Unique identity | Agent ID (`001`, `002`, …) | Stable `agent_id` string (human ID or UUID) |
| Credential | Agent key | API key hash linked to the agent; one or more keys per agent, only one active at a time |
| Heartbeat | Keep-alive messages | Any accepted ingest updates `last_seen`; later an explicit heartbeat endpoint for idle agents |
| Status | Active / disconnected / never connected / inactive | Derived from `last_seen` and a configurable timeout, plus manual disable |
| Inventory | OS, version, hostname, groups | `hostname`, `os`, `os_version`, `agent_version`, `architecture`, `groups`, `labels` |
| Key rotation | Agent key renewal | `rotate-key --agent-id ...` / API endpoint |
| Removal | Agent delete | Deactivate agent, revoke all its keys, retain historical events |
| Configuration | Centralized agent config | Phase 4: config fetch endpoint |
| Active response | Manager-initiated commands | Phase 4: reuse existing Redis Pub/Sub response channel |

## 4. Proposed data model

Add `AgentRow` to `backend/app/alerts/store.py`:

| Column | Type | Purpose |
|---|---|---|
| `agent_id` | `String(128)`, PK | Stable identity; same value used by `ApiKeyRow.agent_id` |
| `name` | `String(255)` | Human-readable label |
| `hostname` | `String(255)`, nullable | Reported host name |
| `os` / `os_version` | `String`, nullable | Inventory |
| `agent_version` | `String`, nullable | Reporter/forwarder version |
| `architecture` | `String`, nullable | e.g. `x86_64` |
| `groups` | `Text` (JSON array) | Logical grouping, e.g. `["linux", "edge"]` |
| `labels` | `Text` (JSON object) | Arbitrary key/value metadata |
| `first_seen` | `DateTime(tz)`, nullable | First ingest/heartbeat |
| `last_seen` | `DateTime(tz)`, nullable | Most recent ingest/heartbeat |
| `is_active` | `Boolean`, default `True` | Manual disable |
| `created_at` / `updated_at` | `DateTime(tz)` | Audit timestamps |
| `enrollment_method` | `String`, nullable | `cli`, `api`, `bootstrap`, `syslog-import` |
| `notes` | `Text`, nullable | Operator notes |

Relationship: `ApiKeyRow.agent_id` → `AgentRow.agent_id` is logical at first; a hard FK can be added after backfill.

### Backfill

On migration/startup, create `AgentRow` records for every distinct `ApiKeyRow.agent_id` that exists, using `source_name` as `name` and `created_at` as `first_seen`. This covers `bootstrap`, `local-dev-all`, and any existing agent keys without breaking them.

## 5. API surface

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/agents` | Admin | Create/enroll an agent and optionally issue its first key |
| `GET` | `/api/v1/agents` | Analyst | List agents with derived status, `last_seen`, group, key count |
| `GET` | `/api/v1/agents/{agent_id}` | Analyst | Detail: inventory, status, recent events, linked alerts |
| `PATCH` | `/api/v1/agents/{agent_id}` | Admin | Update name, groups, labels, inventory, active flag |
| `DELETE` | `/api/v1/agents/{agent_id}` | Admin | Deactivate agent and revoke its keys; keep history |
| `POST` | `/api/v1/agents/{agent_id}/heartbeat` | That agent's key | Update `last_seen` and optional metadata |
| `POST` | `/api/v1/agents/{agent_id}/keys/rotate` | Admin | Issue a new key and revoke the old one |
| `GET` | `/api/v1/agents/stale?minutes=...` | Analyst | Agents not seen within the threshold |

### Automatic heartbeat

For the MVP, **do not require a new agent protocol**: every successful `POST /api/v1/ingest` updates `last_seen` for the principal's `agent_id`. The explicit heartbeat endpoint is added later for agents that may be idle but healthy.

## 6. Status derivation

Compute status at query time from `last_seen` and `AGENT_HEARTBEAT_TIMEOUT_SECONDS` (default `300`):

| Status | Condition |
|---|---|
| `never_connected` | `last_seen is None` |
| `active` | `last_seen` within timeout and `is_active = True` |
| `disconnected` | `last_seen` older than timeout |
| `inactive` | `is_active = False` |

Optionally cache derived status in Redis for list-heavy queries.

### Stale-agent detection

A background task scans for `disconnected` agents and publishes a synthetic event:

```json
{"event": {"category": "agent", "action": "agent_disconnected", "outcome": "failure"}}
```

A new rule (for example `6001`) can then alert on it. This turns "agent stopped reporting" into a normal SIEM detection.

## 7. CLI extensions

Build on the earlier key-lifecycle discussion:

- `list-agents` — agent table with status and last seen.
- `create-agent --agent-id ... --name ...` — create identity only.
- `enroll-agent --agent-id ... --name ...` — create identity + first key.
- `list-keys --agent-id ...` — key metadata, never raw keys.
- `revoke-key --agent-id ...` — set `is_active=False`.
- `rotate-key --agent-id ...` — new key + revoke old.
- `remove-agent --agent-id ...` — deactivate + revoke.

Keep the existing `create-key` command working for backward compatibility.

## 8. Frontend

Add an **Agents** page under the MANAGE section:

- Table: name / ID, status badge, OS, groups, last seen, key state.
- Filters: status, group, free-text search.
- Detail view: inventory, recent normalized events, linked alerts, key actions.
- Actions: rotate key, disable/enable, remove, view events.
- Reuse existing `StatusBadge` tones (`good`, `bad`, `neutral`).

Update the Sources page to link to Agents and explain that unmanaged Syslog sources are not enrolled agents.

## 9. Security rules

- Enrollment, update, rotate, and remove require **admin** auth today; later map to an OIDC admin role.
- Agent-facing endpoints only accept a key whose `agent_id` matches the path.
- Never return raw keys or key hashes after creation; only show metadata and creation time.
- Rate-limit enrollment and heartbeat endpoints.
- Syslog remains unauthenticated; optionally create "static source" agent records keyed by syslog hostname later.

## 10. Phased delivery

| Phase | Scope | Exit criteria |
|---|---|---|
| **0 — Key lifecycle** | `list-keys`, `revoke-key`, `rotate-key` CLI | Can rotate and revoke without direct DB edits |
| **1 — Registry core** | `AgentRow`, migration/backfill, list/detail API, ingest updates `last_seen`, read-only Agents page | Can see agents, status, and last seen |
| **2 — Management** | Enrollment, inventory, groups/labels, heartbeat endpoint, agent/keys actions | Can enroll, update, rotate, disable, and remove agents from UI/API |
| **3 — Staleness detection** | Background scan, synthetic disconnect events, rule `6001`, UI alerting | Agent silence produces an alert |
| **4 — Config & response** | Config fetch endpoint, reuse Redis response channel for agent tasks | Can distribute config and dispatch a simple response action |
| **5 — Scale & RBAC** | Redis heartbeat buffer, pagination/indexes, SSO-backed roles, clustering considerations | Handles many agents with role-based access |

## 11. Testing strategy

- **Unit:** status derivation, backfill, key rotation, agent-scoped authorization.
- **Integration:** enroll → ingest → `last_seen` updates → status `active` → wait → `disconnected` → stale alert; revoked key gets `401`; agent A cannot modify agent B.
- **Frontend:** production build must pass; add component tests if a test runner is introduced.
- **Regression:** existing 34 backend tests must keep passing after each phase.

## 12. Explicitly out of scope (for now)

- Building/installing an actual endpoint agent binary or OS packages.
- Automatic agent upgrades.
- Mutual TLS or encrypted bidirectional manager/agent transport beyond the current HTTPS/API-key model.
- Wazuh manager clustering.
- Full Wazuh centralized configuration syntax.
- Replacing Syslog with a proprietary agent protocol.

## 13. Definition of done for the MVP

Phases 0–2 are the MVP. It is done when an operator can:

1. Enroll an agent and receive a key.
2. See that agent in the UI with status and last seen.
3. Rotate or revoke its key without touching the database.
4. See events and alerts attributed to that agent.
5. Remove the agent while retaining its historical events.

That delivers the core of a Wazuh-style agent manager while preserving the current ingestion pipeline and Syslog compatibility.
