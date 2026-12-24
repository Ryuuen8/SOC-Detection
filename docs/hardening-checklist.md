# SignalScope Hardening Checklist

## Local Compose baseline

- Copy `.env.example` to `.env`; replace the PostgreSQL and Keycloak placeholders with independent secrets (for example, `openssl rand -hex 32`). Keep `.env` out of version control and rotate credentials if it was ever shared.
- Keep `OIDC_ENABLED=false` only for a single-user local lab. For shared access, enable OIDC, use HTTPS for browser/API origins, restrict Keycloak redirect URIs, and replace the imported demo credentials immediately; the realm marks their initial passwords for mandatory change.
- Keep `ALLOWED_ORIGINS` limited to the exact UI origins. Never add `*` when credentials are enabled.
- `APP_BIND_ADDRESS` and `SYSLOG_BIND_ADDRESS` default to loopback. If remote agents need access, bind only to a trusted interface and enforce firewall/VPN restrictions; syslog is unauthenticated.
- PostgreSQL and Redis have no published host ports; keep them on the Compose network. Do not add public port mappings.
- The backend image runs as an unprivileged user. The host's syslog port 514 maps to unprivileged container port 5514.
- Keep `SOAR_AUTO_EXECUTE=false` and `ALLOW_ACTIVE_RESPONSE=false` until response actions have been reviewed. Approval is not a substitute for enabling active response; both controls must permit dispatch.
- Set a unique `LAB_SSH_PASSWORD` before starting the optional SSH lab; it has no built-in password fallback.
- Keep `LLM_ENABLED=false` unless an approved provider, data-handling policy, and outbound network policy are configured. Do not send secrets or raw customer telemetry to unapproved services.
- Never put API keys, OIDC tokens, or service credentials in `VITE_*` variables: Vite embeds those values in public browser assets. UI credentials are held in the current browser session.

## Operations and verification

- Review Compose changes with `docker compose config --quiet`; verify only the API and explicitly selected syslog interfaces are published.
- Confirm `app`, `postgres`, and `redis` healthchecks pass. Enable the optional Keycloak profile only after setting its bootstrap password.
- Rotate API keys after personnel or agent changes; revoke unused keys. Store production credentials in a deployment secret manager rather than a checked-in env file.
- Review detection rule reload rejections and application logs by `X-Request-ID`. Do not expose stack traces or debug mode to clients.
- Keep IOC feed synchronization on HTTPS and webhook destinations explicitly configured and reviewed.
- Test large/batched ingestion limits, RBAC boundaries, active-response validation, UEBA learning behavior, and SOAR approval gates before upgrading.
- The repository has no frontend container Dockerfile; build the Vite UI with `cd frontend && npm run build` and serve it behind a trusted HTTPS frontend/reverse proxy for shared deployments.
