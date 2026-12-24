from __future__ import annotations

import hashlib
import logging
import os
import time
import uuid
from math import ceil

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.alerts.store import get_api_key
from app.core.rbac import api_key_scopes, validate_oidc_token
from app.core.security_types import Principal

def _rate_limit_per_minute() -> int:
    # INGEST_RATE_LIMIT_PER_MIN is the documented name; the older name is still accepted.
    return int(os.getenv("INGEST_RATE_LIMIT_PER_MIN", os.getenv("RATE_LIMIT_PER_MINUTE", "120")))


RATE_LIMIT_PER_MINUTE = _rate_limit_per_minute()
RATE_WINDOW_MS = 60_000
logger = logging.getLogger("siem.security")
API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
BEARER_SCHEME = HTTPBearer(auto_error=False)
_API_RATE_LIMIT_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return {count, redis.call('PTTL', KEYS[1])}
"""
_LOCAL_RATE_BUCKETS: dict[str, tuple[int, float]] = {}


ApiKeyPrincipal = Principal


async def authenticate(request: Request, x_api_key: str | None = Security(API_KEY_HEADER), bearer: HTTPAuthorizationCredentials | None = Security(BEARER_SCHEME)) -> ApiKeyPrincipal:
    if not x_api_key and bearer and os.getenv("OIDC_ENABLED", "false").lower() in {"1", "true", "yes", "on"}:
        return await validate_oidc_token(bearer.credentials)
    key = x_api_key or (bearer.credentials if bearer else None)
    if not key:
        raise HTTPException(status_code=401, detail="API key required", headers={"WWW-Authenticate": "Bearer"})
    row = await get_api_key(key)
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or inactive API key", headers={"WWW-Authenticate": "Bearer"})
    return ApiKeyPrincipal(agent_id=row.agent_id, source_name=row.source_name, is_admin=row.is_admin,
                           key_hash=hashlib.sha256(key.encode("utf-8")).hexdigest(),
                           scopes=api_key_scopes(is_admin=row.is_admin, principal_type=getattr(row, "principal_type", "analyst") or "analyst"),
                           principal_type="admin" if row.is_admin else (getattr(row, "principal_type", "analyst") or "analyst"))


async def authenticate_api_key(request: Request, x_api_key: str | None = Security(API_KEY_HEADER), bearer: HTTPAuthorizationCredentials | None = Security(BEARER_SCHEME)) -> ApiKeyPrincipal:
    """API-key-only auth for machine ingestion and agent-scoped operations."""
    key = x_api_key or (bearer.credentials if bearer else None)
    if not key:
        raise HTTPException(status_code=401, detail="API key required", headers={"WWW-Authenticate": "Bearer"})
    row = await get_api_key(key)
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or inactive API key", headers={"WWW-Authenticate": "Bearer"})
    principal_type = getattr(row, "principal_type", "analyst") or "analyst"
    return ApiKeyPrincipal(agent_id=row.agent_id, source_name=row.source_name, is_admin=row.is_admin,
                           key_hash=hashlib.sha256(key.encode("utf-8")).hexdigest(),
                           scopes=api_key_scopes(is_admin=row.is_admin, principal_type=principal_type),
                           principal_type="admin" if row.is_admin else principal_type)


async def enforce_ingest_rate_limit(request: Request, principal: ApiKeyPrincipal = Depends(authenticate_api_key)) -> ApiKeyPrincipal:
    remote_ip = request.client.host if request.client else "unknown"
    bucket = hashlib.sha256(f"{principal.key_hash}|{remote_ip}".encode("utf-8")).hexdigest()
    redis_key = f"siem:ratelimit:{bucket}"
    script = """
    local t = redis.call('TIME')
    local now = t[1] * 1000 + math.floor(t[2] / 1000)
    local window = tonumber(ARGV[1])
    local limit = tonumber(ARGV[2])
    redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
    local count = redis.call('ZCARD', KEYS[1])
    if count >= limit then
      local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
      local retry = math.max(1, math.ceil((tonumber(oldest[2]) + window - now) / 1000))
      return {0, retry}
    end
    redis.call('ZADD', KEYS[1], now, ARGV[3])
    redis.call('PEXPIRE', KEYS[1], window + 1000)
    return {1, 0}
    """
    result = await request.app.state.redis.eval(script, 1, redis_key, RATE_WINDOW_MS, RATE_LIMIT_PER_MINUTE, uuid.uuid4().hex)
    if int(result[0]) == 0:
        retry_after = int(result[1])
        raise HTTPException(status_code=429, detail="Ingestion rate limit exceeded", headers={"Retry-After": str(retry_after)})
    return principal


def _api_rate_policy(path: str) -> tuple[str, str, int]:
    if path.startswith("/api/v1/auth/"):
        return "auth", "AUTH_RATE_LIMIT_PER_MIN", 60
    if path.startswith("/api/v1/intel/ip/"):
        return "intel-ip", "INTEL_RATE_LIMIT_PER_MIN", 120
    return "agents", "API_RATE_LIMIT_PER_MIN", 300


def _local_rate_check(key: str, limit: int) -> tuple[bool, int]:
    now = time.monotonic()
    count, expires = _LOCAL_RATE_BUCKETS.get(key, (0, now + 60))
    if expires <= now:
        count, expires = 0, now + 60
    count += 1
    _LOCAL_RATE_BUCKETS[key] = (count, expires)
    if len(_LOCAL_RATE_BUCKETS) > 10_000:
        for stale_key, (_, stale_expiry) in list(_LOCAL_RATE_BUCKETS.items()):
            if stale_expiry <= now:
                _LOCAL_RATE_BUCKETS.pop(stale_key, None)
    return count <= limit, max(1, ceil(expires - now))


async def enforce_api_rate_limit(request: Request) -> None:
    category, setting, default = _api_rate_policy(request.url.path)
    limit = max(1, int(os.getenv(setting, str(default))))
    remote_ip = request.client.host if request.client else "unknown"
    bucket = hashlib.sha256(f"{category}|{remote_ip}".encode("utf-8")).hexdigest()
    redis_key = f"siem:ratelimit:api:{bucket}"
    redis_client = getattr(request.app.state, "redis", None)
    if redis_client is None:
        allowed, retry_after = _local_rate_check(redis_key, limit)
    else:
        try:
            count, ttl_ms = await redis_client.eval(_API_RATE_LIMIT_SCRIPT, 1, redis_key, RATE_WINDOW_MS)
        except Exception as exc:
            logger.exception("Shared API rate limiter is unavailable")
            raise HTTPException(status_code=503, detail="Rate limiting is temporarily unavailable") from exc
        allowed = int(count) <= limit
        retry_after = max(1, ceil(int(ttl_ms) / 1000))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="API rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )


async def require_admin(principal: ApiKeyPrincipal = Depends(authenticate)) -> ApiKeyPrincipal:
    if "agent:admin" not in principal.scopes:
        raise HTTPException(status_code=403, detail="Administrator permission required")
    return principal


def require_scope(scope: str):
    async def dependency(principal: ApiKeyPrincipal = Depends(authenticate)) -> ApiKeyPrincipal:
        if scope not in principal.scopes:
            raise HTTPException(status_code=403, detail=f"Permission {scope!r} is required")
        return principal
    return dependency


require_agent_read = require_scope("agent:read")
require_agent_write = require_scope("agent:write")
require_soc_read = require_scope("soc:read")
require_soc_admin = require_scope("soc:admin")
