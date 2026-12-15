from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete, select

from app.alerts.store import AgentRow, AlertEventRow, AlertRow, ApiKeyRow, NormalizedEventRow, SessionLocal, create_api_key_record, hash_api_key, init_db, persist_events, save_alert, engine
from app.api.main import app
from app.cli import _run, build_parser
from app.schemas.events import Alert, SecurityEvent


@pytest_asyncio.fixture(autouse=True)
async def db_ready():
    await engine.dispose()
    await init_db()
    yield
    await engine.dispose()


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/15", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


async def cleanup_agents(*agent_ids: str) -> None:
    async with SessionLocal() as session:
        event_ids = list((await session.scalars(select(NormalizedEventRow.event_id).where(NormalizedEventRow.agent_id.in_(agent_ids)))).all())
        if event_ids:
            alert_ids = list((await session.scalars(select(AlertEventRow.alert_id).where(AlertEventRow.event_id.in_(event_ids)))).all())
            await session.execute(delete(AlertEventRow).where(AlertEventRow.event_id.in_(event_ids)))
            if alert_ids:
                await session.execute(delete(AlertRow).where(AlertRow.alert_id.in_(alert_ids)))
            await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id.in_(event_ids)))
        await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_(agent_ids)))
        await session.execute(delete(AgentRow).where(AgentRow.agent_id.in_(agent_ids)))
        await session.commit()


@pytest.mark.asyncio
async def test_management_api_lifecycle_and_history(redis_store):
    suffix = uuid.uuid4().hex[:10]
    admin_id, agent_a, agent_b = (f"p2-admin-{suffix}", f"p2-a-{suffix}", f"p2-b-{suffix}")
    admin_key = await create_api_key_record(admin_id, "Phase 2 admin", is_admin=True)
    app.state.redis = redis_store
    headers = {"X-API-Key": admin_key}
    prior_redis = getattr(app.state, "redis", None)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # Enrollment is admin-only and rate limited, returns its secret once.
            denied = await client.post("/api/v1/agents", json={"name": "Denied"})
            assert denied.status_code == 401
            created = await client.post("/api/v1/agents", headers=headers, json={"agent_id": agent_a, "name": "Sensor A", "os": "linux", "groups": ["edge"], "labels": {"site": "west"}})
            assert created.status_code == 200
            body = created.json()
            agent_key = body["api_key"]
            assert agent_key and body["enrollment_method"] == "api"
            assert body["api_key_metadata"]["id"]
            assert "key_hash" not in body and "key_hash" not in body["api_key_metadata"]
            forbidden_patch = await client.patch(f"/api/v1/agents/{agent_a}", headers={"X-API-Key": agent_key}, json={"name": "not-admin"})
            assert forbidden_patch.status_code == 403
            duplicate = await client.post("/api/v1/agents", headers=headers, json={"agent_id": agent_a, "name": "Duplicate"})
            assert duplicate.status_code == 409
            enrolled_b = await client.post("/api/v1/agents", headers=headers, json={"agent_id": agent_b, "name": "Sensor B"})
            assert enrolled_b.status_code == 200

            # Normal ingest updates registry heartbeat and host metadata.
            ingested = await client.post("/api/v1/ingest", headers={"X-API-Key": agent_key}, json={"host": {"name": "sensor-a-host", "os": "linux"}, "event": {"category": "process"}})
            assert ingested.status_code == 202
            detail = (await client.get(f"/api/v1/agents/{agent_a}", headers=headers)).json()
            assert detail["status"] == "active" and detail["last_seen"] and detail["hostname"] == "sensor-a-host"

            # Heartbeat is strictly scoped to the key's own identity.
            cross = await client.post(f"/api/v1/agents/{agent_b}/heartbeat", headers={"X-API-Key": agent_key}, json={"os": "windows"})
            assert cross.status_code == 403
            beat = await client.post(f"/api/v1/agents/{agent_a}/heartbeat", headers={"X-API-Key": agent_key}, json={"os": "linux", "os_version": "6.8", "agent_version": "1.2.3", "architecture": "x86_64"})
            assert beat.status_code == 200
            detail = (await client.get(f"/api/v1/agents/{agent_a}", headers=headers)).json()
            assert detail["os_version"] == "6.8" and detail["agent_version"] == "1.2.3"

            patched = await client.patch(f"/api/v1/agents/{agent_a}", headers=headers, json={"groups": ["prod", "linux"], "labels": {"zone": "dmz"}, "is_active": False})
            assert patched.status_code == 200 and patched.json()["status"] == "inactive"
            disabled_ingest = await client.post("/api/v1/ingest", headers={"X-API-Key": agent_key}, json={"host": {"name": "sensor-a-host"}})
            assert disabled_ingest.status_code == 401
            enabled = await client.patch(f"/api/v1/agents/{agent_a}", headers=headers, json={"is_active": True})
            assert enabled.status_code == 200

            # Force the DB timestamp to be authoritative for this stale-age fixture.
            await redis_store.delete(f"agent:hb:meta:{agent_a}")
            async with SessionLocal() as session:
                row = await session.get(AgentRow, agent_a)
                row.last_seen = datetime.now(timezone.utc) - timedelta(minutes=6)
                await session.commit()
            stale = await client.get("/api/v1/agents/stale", headers=headers, params={"minutes": 5})
            assert stale.status_code == 200 and any(item["agent_id"] == agent_a for item in stale.json())

            # Rotate returns one secret and immediately invalidates its predecessor.
            rotated = await client.post(f"/api/v1/agents/{agent_a}/keys/rotate", headers=headers)
            assert rotated.status_code == 200
            new_key = rotated.json()["api_key"]
            assert new_key and rotated.json()["key"]["id"] and "key_hash" not in rotated.json()["key"]
            assert (await client.post("/api/v1/ingest", headers={"X-API-Key": agent_key}, json={"host": {"name": "sensor-a-host"}})).status_code == 401
            assert (await client.post("/api/v1/ingest", headers={"X-API-Key": new_key}, json={"host": {"name": "sensor-a-host"}})).status_code == 202

            # Insert normalized event + linked alert, then verify soft removal retains both.
            event_id = str(uuid.uuid4())
            event = SecurityEvent(event_id=event_id, timestamp=datetime.now(timezone.utc), host={"name": "sensor-a-host"}, labels={"ingest.agent_id": agent_a}, raw_log="history fixture", **{"event.category": "process"})
            await persist_events([event])
            alert = Alert(rule_id="3001", rule_name="Retained alert", severity=7, host_name="sensor-a-host", mitre_tactic="Discovery", mitre_technique="T1082", matched_events=[event_id])
            await save_alert(alert)
            removed = await client.delete(f"/api/v1/agents/{agent_a}", headers=headers)
            assert removed.status_code == 200 and removed.json()["historical_data_retained"] is True
            assert (await client.post("/api/v1/ingest", headers={"X-API-Key": new_key}, json={"host": {"name": "sensor-a-host"}})).status_code == 401
            async with SessionLocal() as session:
                assert await session.get(NormalizedEventRow, event_id) is not None
                assert await session.get(AlertRow, alert.alert_id) is not None
                assert await session.get(AgentRow, agent_a)
    finally:
        await cleanup_agents(admin_id, agent_a, agent_b)
        app.state._state.pop("redis", None)


@pytest.mark.asyncio
async def test_phase2_cli_agent_commands(capsys):
    suffix = uuid.uuid4().hex[:10]
    bare_id, enrolled_id = f"p2-cli-{suffix}", f"p2-enroll-{suffix}"
    try:
        await _run(build_parser().parse_args(["create-agent", "--agent-id", bare_id, "--name", "CLI Sensor", "--os", "linux", "--group", "edge", "--group", "test"]))
        assert "Created agent_id=" in capsys.readouterr().out
        await _run(build_parser().parse_args(["list-agents"]))
        listing = capsys.readouterr().out
        assert bare_id in listing and "never_connected" in listing
        await _run(build_parser().parse_args(["enroll-agent", "--agent-id", enrolled_id, "--name", "CLI Enrolled", "--os", "linux"]))
        output = capsys.readouterr().out
        token = output.split("API key (shown once): ", 1)[1].splitlines()[0]
        assert token and await __import__("app.alerts.store", fromlist=["get_api_key"]).get_api_key(token)
        await _run(build_parser().parse_args(["remove-agent", "--agent-id", enrolled_id]))
        assert "historical events retained" in capsys.readouterr().out
        assert await __import__("app.alerts.store", fromlist=["get_api_key"]).get_api_key(token) is None
    finally:
        await cleanup_agents(bare_id, enrolled_id)
