from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx
import jwt
import pytest
import pytest_asyncio
import redis.asyncio as redis
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.utils import base64url_encode
from sqlalchemy import delete

from app.alerts.store import AgentRow, ApiKeyRow, SessionLocal, create_agent_record, create_api_key_record, engine
from app.api.main import app
from app.engine.heartbeat_buffer import flush_heartbeats_now


@pytest_asyncio.fixture(autouse=True)
async def db_ready():
    await engine.dispose()
    from app.alerts.store import init_db
    await init_db()
    yield
    await engine.dispose()


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/12", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


async def _cleanup(*agent_ids: str):
    async with SessionLocal() as session:
        await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_(agent_ids)))
        await session.execute(delete(AgentRow).where(AgentRow.agent_id.in_(agent_ids)))
        await session.commit()


@pytest.mark.asyncio
async def test_heartbeat_coalescing_and_redis_aware_status(redis_store):
    agent_id = f"p5-heartbeat-{uuid.uuid4().hex[:10]}"
    _, token = await create_agent_record(agent_id=agent_id, name="Buffered sensor", issue_key=True)
    viewer_id = f"p5-viewer-{uuid.uuid4().hex[:10]}"
    analyst_token = await create_api_key_record(viewer_id, "Heartbeat test analyst")
    app.state.redis = redis_store
    try:
        old_seen = datetime.now(timezone.utc) - timedelta(hours=2)
        async with SessionLocal() as session:
            row = await session.get(AgentRow, agent_id)
            row.last_seen = old_seen
            await session.commit()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            headers = {"X-API-Key": token}
            for index in range(20):
                response = await client.post("/api/v1/ingest", headers=headers, json={"host": {"name": f"sensor-{index}", "os": "linux"}, "event": {"category": "process"}})
                assert response.status_code == 202
            assert await redis_store.sismember("agent:hb:dirty", agent_id)
            metadata = await redis_store.hgetall(f"agent:hb:meta:{agent_id}")
            assert metadata["last_seen"] and metadata["hostname"] == "sensor-19"
            async with SessionLocal() as session:
                before_flush = await session.get(AgentRow, agent_id)
                assert before_flush.last_seen.replace(tzinfo=timezone.utc) == old_seen
            page = await client.get("/api/v1/agents", headers={"X-API-Key": analyst_token}, params={"limit": 50, "q": agent_id})
            assert page.status_code == 200
            item = page.json()["items"][0]
            assert item["status"] == "active" and item["hostname"] == "sensor-19"
        assert await flush_heartbeats_now(redis_store) >= 1
        async with SessionLocal() as session:
            persisted = await session.get(AgentRow, agent_id)
            assert persisted.last_seen.replace(tzinfo=timezone.utc) > old_seen
            assert persisted.hostname == "sensor-19" and persisted.os == "linux"
        assert not await redis_store.sismember("agent:hb:dirty", agent_id)
    finally:
        await _cleanup(agent_id, viewer_id)
        await redis_store.srem("agent:hb:dirty", agent_id)
        await redis_store.delete(f"agent:hb:meta:{agent_id}")
        app.state._state.pop("redis", None)


@pytest.mark.asyncio
async def test_agent_fleet_pagination_sorting_and_analyst_scope(redis_store):
    suffix = uuid.uuid4().hex[:8]
    analyst_id = f"p5-analyst-{suffix}"
    ids = [f"p5-fleet-{suffix}-{index}" for index in range(3)]
    token = await create_api_key_record(analyst_id, "Phase 5 analyst")
    for index, agent_id in enumerate(ids):
        await create_agent_record(agent_id=agent_id, name=f"Fleet {index}")
    app.state.redis = redis_store
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            headers = {"X-API-Key": token}
            first = await client.get("/api/v1/agents", headers=headers, params={"q": f"p5-fleet-{suffix}", "limit": 2, "offset": 0, "sort_by": "name", "sort_dir": "asc"})
            second = await client.get("/api/v1/agents", headers=headers, params={"q": f"p5-fleet-{suffix}", "limit": 2, "offset": 2, "sort_by": "name", "sort_dir": "asc"})
            assert first.status_code == second.status_code == 200
            assert first.json()["total"] == second.json()["total"] == 3
            assert len(first.json()["items"]) == 2 and len(second.json()["items"]) == 1
            assert first.json()["items"][0]["name"] == "Fleet 0"
            denied_create = await client.post("/api/v1/agents", headers=headers, json={"name": "Denied"})
            denied_patch = await client.patch(f"/api/v1/agents/{ids[0]}", headers=headers, json={"name": "Denied"})
            assert denied_create.status_code == denied_patch.status_code == 403
            legacy = await client.get("/api/v1/agents", headers=headers, params={"q": f"p5-fleet-{suffix}"})
            assert isinstance(legacy.json(), list) and len(legacy.json()) == 3
    finally:
        await _cleanup(analyst_id, *ids)
        app.state._state.pop("redis", None)


@pytest.mark.asyncio
async def test_oidc_operator_scope_mapping(redis_store, monkeypatch):
    import app.core.rbac as rbac

    suffix = uuid.uuid4().hex[:8]
    admin_agent = f"p5-oidc-setup-{suffix}"
    target_agent = f"p5-oidc-target-{suffix}"
    await create_api_key_record(admin_agent, "OIDC test setup", is_admin=True)
    await create_agent_record(agent_id=target_agent, name="OIDC target")
    app.state.redis = redis_store
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://issuer.example.test")
    monkeypatch.setenv("OIDC_AUDIENCE", "soc-api")
    monkeypatch.setenv("OIDC_JWKS_URL", f"https://issuer.example.test/{suffix}/jwks")
    monkeypatch.setenv("OIDC_ROLE_CLAIM", "realm_access.roles")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    kid = f"kid-{suffix}"
    jwk = {
        "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
        "n": base64url_encode(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")).decode(),
        "e": base64url_encode(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")).decode(),
    }

    async def fake_jwks(_url):
        return {"keys": {kid: jwk}}

    monkeypatch.setattr(rbac, "_get_jwks", fake_jwks)
    token = jwt.encode({"sub": "operator-user", "iss": "https://issuer.example.test", "aud": "soc-api",
                        "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
                        "realm_access": {"roles": ["soc-operator"]}}, private_key, algorithm="RS256", headers={"kid": kid})
    no_role_token = jwt.encode({"sub": "unassigned-user", "iss": "https://issuer.example.test", "aud": "soc-api",
                                "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
                                "realm_access": {"roles": []}}, private_key, algorithm="RS256", headers={"kid": kid})
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            headers = {"Authorization": f"Bearer {token}"}
            changed = await client.patch(f"/api/v1/agents/{target_agent}", headers=headers, json={"name": "Updated by operator"})
            readable = await client.get("/api/v1/alerts", headers=headers)
            denied_delete = await client.delete(f"/api/v1/agents/{target_agent}", headers=headers)
            denied_unassigned = await client.get("/api/v1/events", headers={"Authorization": f"Bearer {no_role_token}"})
            assert changed.status_code == 200 and changed.json()["name"] == "Updated by operator"
            assert readable.status_code == 200
            assert denied_delete.status_code == 403
            assert denied_unassigned.status_code == 403
    finally:
        await _cleanup(admin_agent, target_agent)
        app.state._state.pop("redis", None)
