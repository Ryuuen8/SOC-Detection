# Authentication Decision: API Keys by Default, Optional Keycloak RBAC

Date: 2026-12-09
Status: Updated — Keycloak is an opt-in profile; API-key-only startup remains the default.

## Decision

Keep the standalone deployment working with API keys and no identity-provider dependency. Add an optional Keycloak OIDC profile for analyst, operator, and administrator access when the system is shared or deployed beyond a single operator.

API keys remain the machine credential for ingest, heartbeats, configuration fetch, and agent task acknowledgement. OIDC access tokens are for interactive SOC users. `OIDC_ENABLED` defaults to `false`; with it disabled, bearer credentials continue to be resolved as API keys.

## Keycloak profile

The optional `sso` Compose profile starts Keycloak and imports `infra/keycloak/realm-soc-platform.json`. The realm contains:

- Public SPA client `soc-ui`, authorization code flow with PKCE S256, and local callbacks on ports 5173 and 3000.
- API audience `soc-api`, included in access-token `aud`.
- Realm roles `soc-analyst`, `soc-operator`, and `soc-admin`.

The React app redirects through Keycloak authorization code + PKCE. It validates `state` and the ID-token `nonce`, refreshes short-lived access tokens, and keeps the OIDC session in browser `sessionStorage`. The API independently validates JWT signature against cached JWKS, issuer, audience, and expiration before granting scopes. Role checks always happen on the API; frontend role display is informational.

| Keycloak realm role | API scopes |
|---|---|
| `soc-analyst` | `soc:read`, `agent:read` |
| `soc-operator` | `soc:read`, `soc:write`, `agent:read`, `agent:write` |
| `soc-admin` | `soc:read`, `soc:write`, `soc:admin`, `agent:read`, `agent:write`, `agent:admin` |

The default role claim path (`realm_access.roles`) is configurable with `OIDC_ROLE_CLAIM`; the three default SOC role names map in `backend/app/core/rbac.py`.

## Local setup

1. Set a unique `KEYCLOAK_ADMIN_PASSWORD` in `.env`; do not use the sample value for a shared deployment. The imported `admin/admin123` and `analyst/analyst123` accounts are local lab users only.
2. Set `OIDC_ENABLED=true` in `.env` and start the optional service with `docker compose --profile sso up -d`.
3. Runtime discovery reads the issuer and client ID from `/api/v1/auth/config`; copy `frontend/.env.example` only to override local browser settings. Start Vite at `http://localhost:5173`.
4. Open Keycloak at `http://localhost:8080`, create a SOC user, and assign one of the three realm roles.
5. Sign in from the SOC app’s Credentials dialog.

Defaults coordinate the browser issuer (`http://localhost:8080/realms/soc-platform`) with the API container’s JWKS URL (`http://keycloak:8080/realms/soc-platform/protocol/openid-connect/certs`). For another hostname or reverse proxy, set the browser authority, API issuer, audience, and JWKS URL so the token `iss` matches exactly and the API can reach the JWKS endpoint. Keep Keycloak behind HTTPS and restrict client redirect URIs and web origins in shared deployments.

The Keycloak service is bound to loopback and uses the development server command for local use. Production deployments should use a supported external Keycloak database, TLS termination, secure browser origins, and a production Keycloak start mode.

## API-key behavior and RBAC

- OIDC off: the existing `BOOTSTRAP_API_KEY` admin workflow and API-key validation work without contacting Keycloak.
- OIDC on: `Authorization: Bearer` is validated as an OIDC JWT; `X-API-Key` remains available for machine clients and continues to be used by the ingest dependency.
- Admin API keys map to all scopes, analyst keys map to read scope, and collector keys remain limited to their agent-scoped endpoints.
- Syslog remains unauthenticated and should be network-restricted.

OIDC browser tokens are not used for ingestion, and Keycloak is not required by the default Compose profile. This keeps the local single-operator path intact while allowing attributable users and centralized role management when needed.
