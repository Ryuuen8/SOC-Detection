from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.utils import base64url_encode

from app.alerts.store import create_api_key_record, engine, init_db
from app.api.main import app
from app.core import rbac


@pytest_asyncio.fixture(autouse=True)
async def database():
    await engine.dispose()
    await init_db()
    yield
    await engine.dispose()


@pytest.fixture
def oidc(monkeypatch):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private.public_key().public_numbers()
    b64 = lambda value: base64url_encode(value.to_bytes((value.bit_length() + 7) // 8, "big")).decode()
    jwk = {"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256", "n": b64(public_numbers.n), "e": b64(public_numbers.e)}
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://issuer.test/realms/soc-platform")
    monkeypatch.setenv("OIDC_AUDIENCE", "soc-api")
    monkeypatch.setenv("OIDC_JWKS_URL", "https://issuer.test/jwks")
    monkeypatch.setenv("OIDC_ROLE_CLAIM", "realm_access.roles")
    async def get_jwks(_url):
        return {"keys": {"test-key": jwk}}
    monkeypatch.setattr(rbac, "_get_jwks", get_jwks)
    rbac.clear_oidc_key_cache()
    def token(roles, **overrides):
        claims = {"sub": "user-123", "preferred_username": "test-user", "email": "test@example.test", "iss": "https://issuer.test/realms/soc-platform", "aud": "soc-api", "iat": datetime.now(timezone.utc), "exp": datetime.now(timezone.utc) + timedelta(minutes=5), "realm_access": {"roles": roles}}
        claims.update(overrides)
        return jwt.encode(claims, private, algorithm="RS256", headers={"kid": "test-key"})
    return token


@pytest.mark.asyncio
async def test_auth_config_tracks_oidc_setting(monkeypatch):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        monkeypatch.setenv("OIDC_ENABLED", "false")
        disabled = await client.get("/api/v1/auth/config")
        assert disabled.json() == {"oidc_enabled": False, "issuer_url": None, "client_id": "soc-ui", "api_key_fallback_enabled": True}
        monkeypatch.setenv("OIDC_ENABLED", "true")
        enabled = await client.get("/api/v1/auth/config")
        assert enabled.json()["oidc_enabled"] is True
        assert enabled.json()["issuer_url"].endswith("/realms/soc-platform")


@pytest.mark.asyncio
async def test_role_mapping_me_and_read_routes(oidc, monkeypatch):
    async def empty(*args, **kwargs): return []
    monkeypatch.setattr("app.api.main.list_alerts", empty)
    monkeypatch.setattr("app.api.main.search_events", empty)
    cases = [
        (["soc-analyst"], {"soc:read", "agent:read"}),
        (["soc-operator"], {"soc:read", "soc:write", "agent:read", "agent:write"}),
        (["soc-admin"], {"soc:read", "soc:write", "soc:admin", "agent:read", "agent:write", "agent:admin"}),
    ]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for roles, permissions in cases:
            headers = {"Authorization": f"Bearer {oidc(roles)}"}
            me = await client.get("/api/v1/auth/me", headers=headers)
            assert me.status_code == 200
            assert set(me.json()["permissions"]) == permissions
            assert me.json()["username"] == "test-user" and me.json()["email"] == "test@example.test"
            assert (await client.get("/api/v1/alerts", headers=headers)).status_code == 200
            assert (await client.get("/api/v1/events", headers=headers)).status_code == 200
            assert (await client.get("/api/v1/agents", headers=headers)).status_code == 200
        analyst = {"Authorization": f"Bearer {oidc(['soc-analyst'])}"}
        assert (await client.patch("/api/v1/agents/not-real", headers=analyst, json={"name": "x"})).status_code == 403


@pytest.mark.asyncio
async def test_invalid_expired_audience_and_signature_rejected(oidc):
    valid = oidc(["soc-analyst"])
    invalid_signature = jwt.encode({"sub": "other", "iss": "https://issuer.test/realms/soc-platform", "aud": "soc-api", "exp": datetime.now(timezone.utc) + timedelta(minutes=1)}, rsa.generate_private_key(public_exponent=65537, key_size=2048), algorithm="RS256", headers={"kid": "test-key"})
    expired = oidc(["soc-analyst"], exp=datetime.now(timezone.utc) - timedelta(minutes=1))
    wrong_audience = oidc(["soc-analyst"], aud="other-api")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        for token in (expired, wrong_audience, invalid_signature):
            response = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
            assert response.status_code == 401


@pytest.mark.asyncio
async def test_ingest_remains_api_key_authenticated_when_oidc_enabled(oidc, monkeypatch):
    monkeypatch.setenv("OIDC_ENABLED", "true")
    key = await create_api_key_record(f"oidc-ingest-{uuid.uuid4().hex[:8]}", "ingest test")
    class Redis:
        async def eval(self, *args): return [1, 0]
        async def xadd(self, *args, **kwargs): return "1-0"
        async def hset(self, *args, **kwargs): return 1
        async def delete(self, *args, **kwargs): return 1
    previous = getattr(app.state, "redis", None)
    app.state.redis = Redis()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        jwt_only = await client.post("/api/v1/ingest", headers={"Authorization": f"Bearer {oidc(['soc-admin'])}"}, json={"event": {"category": "process"}})
        api_key = await client.post("/api/v1/ingest", headers={"X-API-Key": key}, json={"event": {"category": "process"}})
    if previous is not None: app.state.redis = previous
    assert jwt_only.status_code == 401
    assert api_key.status_code == 202
