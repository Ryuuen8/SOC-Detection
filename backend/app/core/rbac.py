"""Permission profiles for API keys and the optional OIDC bearer profile."""
from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any

import httpx
from fastapi import HTTPException

from app.core.security_types import Principal

ROLE_SCOPES = {
    "soc-analyst": frozenset({"soc:read", "agent:read"}),
    "soc-operator": frozenset({"soc:read", "soc:write", "agent:read", "agent:write"}),
    "soc-admin": frozenset({"soc:read", "soc:write", "soc:admin", "agent:read", "agent:write", "agent:admin"}),
}
ADMIN_SCOPES = frozenset({"soc:read", "soc:write", "soc:admin", "agent:read", "agent:write", "agent:admin"})
_jwks_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_jwks_lock = asyncio.Lock()


def api_key_scopes(*, is_admin: bool, principal_type: str) -> frozenset[str]:
    if is_admin:
        return ADMIN_SCOPES
    if principal_type == "collector":
        return frozenset()
    return frozenset({"soc:read", "agent:read"})


def _read_claim(claims: dict[str, Any], path: str) -> Any:
    value: Any = claims
    for piece in path.split("."):
        value = value.get(piece) if isinstance(value, dict) else None
    return value


async def _get_jwks(url: str) -> dict[str, Any]:
    now = time.monotonic()
    cached = _jwks_cache.get(url)
    if cached and cached[0] > now:
        return cached[1]
    async with _jwks_lock:
        cached = _jwks_cache.get(url)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(url)
                response.raise_for_status()
                document = response.json()
            keys = document.get("keys") if isinstance(document, dict) else None
            if not isinstance(keys, list):
                raise ValueError("JWKS document must contain a keys array")
        except Exception as exc:
            raise HTTPException(status_code=503, detail="OIDC signing keys are unavailable") from exc
        result = {str(key.get("kid")): key for key in keys if isinstance(key, dict) and key.get("kid")}
        _jwks_cache[url] = (time.monotonic() + 300, {"keys": result})
        return _jwks_cache[url][1]


async def validate_oidc_token(token: str) -> Principal:
    """Verify a signed JWT using configured issuer/audience and cached JWKS."""
    try:
        import jwt

        issuer = os.getenv("OIDC_ISSUER_URL", "").rstrip("/")
        audience = os.getenv("OIDC_AUDIENCE", "")
        if not issuer or not audience:
            raise ValueError("OIDC_ISSUER_URL and OIDC_AUDIENCE must be configured")
        header = jwt.get_unverified_header(token)
        algorithm = header.get("alg")
        if algorithm not in {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}:
            raise ValueError("Unsupported OIDC signing algorithm")
        pem = os.getenv("OIDC_PUBLIC_KEY")
        if pem:
            key: Any = pem.replace("\\n", "\n")
        else:
            url = os.getenv("OIDC_JWKS_URL", "")
            if not url:
                raise ValueError("OIDC_JWKS_URL or OIDC_PUBLIC_KEY must be configured")
            jwks = await _get_jwks(url)
            jwk = jwks["keys"].get(str(header.get("kid")))
            if jwk is None:
                _jwks_cache.pop(url, None)
                jwks = await _get_jwks(url)
                jwk = jwks["keys"].get(str(header.get("kid")))
            if jwk is None:
                raise ValueError("No matching OIDC signing key")
            key = jwt.PyJWK.from_dict(jwk).key
        claims = jwt.decode(token, key, algorithms=[algorithm], audience=audience, issuer=issuer, options={"require": ["exp", "iss", "aud"]})
        role_claim = os.getenv("OIDC_ROLE_CLAIM", "realm_access.roles")
        roles = _read_claim(claims, role_claim) or []
        roles = set(roles if isinstance(roles, list) else [roles])
        # Keycloak client roles supplement realm roles when present.
        client_roles = _read_claim(claims, f"resource_access.{audience}.roles") or []
        roles.update(client_roles if isinstance(client_roles, list) else [client_roles])
        scopes: set[str] = set()
        for role in roles:
            scopes.update(ROLE_SCOPES.get(str(role), ()))
        username = claims.get("preferred_username") or claims.get("name") or claims.get("azp") or "oidc-user"
        sub = claims.get("sub") or claims.get("azp") or "oidc-user"
        return Principal(agent_id=None, source_name=str(username), is_admin="agent:admin" in scopes,
                         key_hash="oidc:" + str(sub), scopes=frozenset(scopes), principal_type="oidc",
                         username=str(username), email=claims.get("email"),
                         roles=tuple(sorted(str(role) for role in roles if str(role).startswith("soc-"))))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid OIDC bearer token", headers={"WWW-Authenticate": "Bearer"}) from exc


def clear_oidc_key_cache() -> None:
    _jwks_cache.clear()
