from __future__ import annotations

import os

from fastapi import APIRouter, Depends

from app.core.rbac import ROLE_SCOPES
from app.core.security import ApiKeyPrincipal, authenticate

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


def oidc_enabled() -> bool:
    return os.getenv("OIDC_ENABLED", "false").lower() in {"1", "true", "yes", "on"}


@router.get("/config")
async def auth_config() -> dict[str, object]:
    enabled = oidc_enabled()
    return {
        "oidc_enabled": enabled,
        "issuer_url": os.getenv("OIDC_ISSUER_URL", "http://localhost:8080/realms/soc-platform") if enabled else None,
        "client_id": os.getenv("OIDC_CLIENT_ID", "soc-ui"),
        "api_key_fallback_enabled": True,
    }


@router.get("/me")
async def auth_me(principal: ApiKeyPrincipal = Depends(authenticate)) -> dict[str, object]:
    if principal.principal_type == "oidc":
        roles = list(principal.roles)
        username = principal.username or principal.source_name
        email = principal.email
        auth_type = "oidc"
    else:
        roles = ["soc-admin"] if principal.is_admin else []
        username = principal.source_name
        email = None
        auth_type = "api_key"
    return {
        "authenticated": True,
        "auth_type": auth_type,
        "username": username,
        "email": email,
        "roles": roles,
        "permissions": sorted(principal.scopes),
    }
