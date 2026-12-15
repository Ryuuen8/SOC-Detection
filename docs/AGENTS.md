# Project Guardrails & Mandatory Reading Router

## Core Goal & Non-Negotiables
- This is a standalone SIEM/SOC detection and correlation platform (FastAPI + Redis Streams + PostgreSQL + YAML Sigma Rule Engine), completely separate from the Network Monitoring Tool.
- Preserve 100% backward compatibility with all existing YAML rules and keep all existing backend `pytest` tests passing before finishing any task.
- Never invent schema fields; check `backend/app/schemas/` and `docs/project-scope-and-roadmap.md` first (e.g., DNS fields are `dns.query_name`, `dns.query_type`, `dns.response_code`).

## Mandatory Pre-Task Document Routing
Before writing or editing code, read ONLY the doc matching your task:
1. **Detection Rules, Decoders, or Kill-Chain Correlation:** Read `docs/project-scope-and-roadmap.md` (and `docs/system-verification.md` if present). Do NOT modify agent registry tables or CLI key management.
2. **Agent Enrollment, Key Lifecycle, Heartbeats, or Agents UI:** Read `docs/agent-manager-plan.md` and follow its phased delivery order strictly.
3. **Authentication / SSO / API Keys:** Read `docs/authentication-decision.md`.
