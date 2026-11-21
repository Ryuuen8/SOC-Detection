# Authentication Decision: API Keys Now, SSO/OIDC Later

Date: 2026-11-21  
Status: Accepted for the current development stage

## Context

The backend currently has a single HTTP authentication mechanism: API keys. `backend/app/core/security.py` resolves `X-API-Key` or `Authorization: Bearer ...` against the `ApiKeyRow` table (`backend/app/alerts/store.py`) and exposes an `is_admin` flag for the rule-reload endpoint. In the React UI, an analyst saves one key in the top bar; it is shared with the Events page through `ApiKeyContext` and sent on every protected request.

There is no user table, password hashing, login endpoint, session store, JWT validation, or identity provider integration. Syslog input is unauthenticated by design and is restricted only by network exposure.

## Decision

**Keep API keys as the only HTTP authentication mechanism for now.** Do not add users, passwords, sessions, JWT, or an external identity provider during the current development stage.

The existing top-bar key control remains the analyst entry point, and API keys continue to authenticate both machine ingestion (`POST /api/v1/ingest`) and analyst read/admin endpoints. `GET /api/v1/health` remains open for liveness checks.

### Rationale

- The stack is still a local, single-operator development/lab system; an IdP adds infrastructure that is not yet justified.
- One credential type covers both agents and the UI with minimal code and no new runtime dependency.
- The current deployment, docs, and 34 backend tests remain valid with no migration.
- SSO can be introduced later without changing the ingestion contract, because agent credentials and analyst credentials are already separate concerns in practice.

## Keycloak / SSO evaluation

Keycloak was evaluated as the self-hosted OIDC candidate. It was **not adopted now**, but it remains the preferred IdP if SSO is added later.

| Scenario | Fit | Notes |
|---|---|---|
| Multi-user / shared SOC deployment | 8/10 | Central accounts, MFA, lockout, audit, and role management replace code we would otherwise have to write. |
| Local single-operator Kali lab | 4/10 | Extra container, database schema, realm/client setup, and Docker networking complexity outweigh the benefit today. |
| Enterprise-SSO demo / portfolio | 9/10 | A real IdP with standard OIDC flows demonstrates the intended production design. |

Strengths for this system: no user model to build in the backend, realm roles map cleanly to the existing admin concept, standards-based Authorization Code + PKCE/JWKS validation, and better login security controls than a hand-rolled login form.

Costs: additional Compose service and memory, realm/client configuration, redirect-URI and web-origin setup, a browser-facing issuer URL that the backend container must also validate against, TLS/`Secure` cookie handling in real deployments, and stub-provider support in tests.

No Keycloak or OIDC code, containers, or configuration were added as part of this decision.

## Deferred plan: generic OIDC with a Keycloak-first profile

When the system moves beyond single-operator development:

1. **Backend:** implement generic OIDC discovery and Authorization Code + PKCE, verify ID/access tokens via JWKS with `iss`, `aud`, and `exp` checks. Do not bind the code to Keycloak-specific endpoints.
2. **Session:** issue an opaque server-side session held in an `httpOnly` cookie; store the session in Redis or a signed cookie containing only minimal claims. Add `/api/v1/auth/login`, `/callback`, `/me`, and `/logout`.
3. **Authorization:** map an IdP role such as `siem-admin` to the current admin check used by `/api/v1/admin/rules/reload`; `siem-analyst` gets read access to alerts, events, and rules.
4. **Deployment:** add Keycloak behind an optional Compose profile (for example `sso`) with a realm-export JSON so it starts preconfigured. Keep the default profile unchanged.
5. **Networking:** account for the browser reaching Keycloak at `localhost:8080` while the backend container reaches it at `keycloak:8080`; configure a consistent issuer/hostname or separate discovery URL and expected issuer.
6. **Frontend:** replace the top-bar key form with a login button and user menu, bootstrap via `GET /auth/me`, and redirect to login on `401`. Keep API keys visible only as ingestion credentials on the Data sources page.
7. **Ingestion:** retain API keys for `POST /api/v1/ingest` and keep Syslog unauthenticated and network-restricted.
8. **Testing:** use a stub OIDC provider or signed-token fixtures so the default test suite does not require a live IdP.
9. **Production:** terminate TLS at a reverse proxy and use `Secure` cookies; localhost development may use `Secure=false`.

## Consequences

- **Positive:** no extra moving parts today; current workflows, deployment, and tests stay unchanged; clear upgrade path that does not disturb ingestion.
- **Negative:** no per-user attribution, MFA, central account lifecycle, or SSO audit trail. Anyone holding the shared key has the same access, and keys must be rotated manually.

## Revisit trigger

Reopen this decision when any of the following becomes true: more than one analyst needs access, the stack is shared or deployed beyond localhost, MFA or central identity becomes a requirement, or compliance requires attributable user logins.
