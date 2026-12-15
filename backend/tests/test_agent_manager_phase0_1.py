from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete, select

from app.alerts.store import AgentRow, AlertRow, ApiKeyRow, NormalizedEventRow, SessionLocal, backfill_agents, create_api_key_record, hash_api_key, init_db, list_api_keys, persist_events, save_alert, engine
from app.engine.heartbeat_buffer import flush_heartbeats_now
from app.api.agents import derive_status
from app.api.main import app
from app.cli import _run, build_parser
from app.core.security import authenticate
from app.schemas.events import Alert, SecurityEvent


@pytest_asyncio.fixture(autouse=True)
async def initialized_db():
    await engine.dispose()
    await init_db()
    try:
        yield
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def redis_store():
    test_url = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = test_url.rsplit("/", 1)
    client = redis.from_url(parts[0] + "/15", decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


async def clean_agent(agent_id: str):
    async with SessionLocal() as session:
        await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id))
        await session.execute(delete(AgentRow).where(AgentRow.agent_id == agent_id))
        await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.agent_id == agent_id))
        await session.commit()


@pytest.mark.asyncio
async def test_phase0_cli_hides_secrets_revokes_and_rotates(capsys, redis_store):
    agent_id = "phase01-cli-fixture"
    old_key = await create_api_key_record(agent_id, "CLI Fixture", is_admin=True)
    old_digest = hash_api_key(old_key)
    try:
        await _run(build_parser().parse_args(["list-keys", "--agent-id", agent_id]))
        listing = capsys.readouterr().out
        key_row = (await list_api_keys(agent_id))[0]
        assert key_row.key_id in listing
        assert old_key not in listing
        assert old_digest not in listing
        assert "CLI Fixture" in listing

        await _run(build_parser().parse_args(["revoke-key", "--agent-id", agent_id, "--key-id", key_row.key_id]))
        assert "Revoked 1" in capsys.readouterr().out
        app.state.redis = redis_store
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/api/v1/ingest", headers={"X-API-Key": old_key}, json={"host": {"name": "cli-host"}})
        assert response.status_code == 401

        # Re-enable through the original create command, retaining backward-compatible flags.
        replacement = await create_api_key_record(agent_id, "CLI Fixture", is_admin=True)
        await _run(build_parser().parse_args(["rotate-key", "--agent-id", agent_id]))
        rotated_output = capsys.readouterr().out
        new_key = rotated_output.split("API key (shown once): ", 1)[1].splitlines()[0]
        assert new_key and new_key != replacement
        keys = await list_api_keys(agent_id)
        assert sum(row.is_active for row in keys) == 1
        assert all(row.is_admin and row.source_name == "CLI Fixture" for row in keys)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            denied = await client.post("/api/v1/ingest", headers={"X-API-Key": replacement}, json={"host": {"name": "cli-host"}})
            accepted = await client.post("/api/v1/ingest", headers={"X-API-Key": new_key}, json={"host": {"name": "cli-host"}})
        assert denied.status_code == 401
        assert accepted.status_code == 202
    finally:
        await clean_agent(agent_id)
        app.state._state.pop("redis", None)


@pytest.mark.asyncio
async def test_agent_backfill_heartbeat_and_derived_status(redis_store):
    agent_id = "phase01-status-fixture"
    now = datetime.now(timezone.utc)
    raw_key = "legacy-test-token"
    async with SessionLocal() as session:
        session.add(ApiKeyRow(key_hash=hash_api_key(raw_key), agent_id=agent_id, source_name="Backfilled Sensor", is_active=True, is_admin=False, created_at=now))
        await session.commit()
    try:
        await backfill_agents()
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            assert agent and agent.name == "Backfilled Sensor" and agent.last_seen is None
            assert agent.enrollment_method == "bootstrap"
            assert derive_status(agent) == "never_connected"
        app.state.redis = redis_store
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/api/v1/ingest", headers={"X-API-Key": raw_key}, json={"host": {"name": "reported-host", "os": "linux"}})
        assert response.status_code == 202
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            assert agent.first_seen is not None and agent.last_seen is None
        assert derive_status(agent) == "never_connected"  # DB remains untouched until the batch flush.
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            overrides = await client.get("/api/v1/agents", headers={"X-API-Key": raw_key}, params={"limit": 10, "q": agent_id})
        assert overrides.status_code == 200
        assert overrides.json()["items"][0]["status"] == "active"
        await flush_heartbeats_now(redis_store)
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            assert agent.last_seen is not None and agent.hostname == "reported-host"
            assert derive_status(agent) == "active"
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            agent.last_seen = now - timedelta(seconds=301)
            assert derive_status(agent) == "disconnected"
            agent.is_active = False
            assert derive_status(agent) == "inactive"
            await session.commit()
    finally:
        await clean_agent(agent_id)
        app.state._state.pop("redis", None)


@pytest.mark.asyncio
async def test_agent_list_filters_and_detail_response():
    agent_id = "phase01-api-fixture"
    token = await create_api_key_record(agent_id, "API Fixture")
    event_id = "phase01-event-fixture"
    event = SecurityEvent(event_id=event_id, timestamp=datetime.now(timezone.utc), host={"name": "api-fixture-host"}, labels={"ingest.agent_id": agent_id}, raw_log="phase01 fixture", **{"event.category": "process"})
    alert = Alert(rule_id="3001", rule_name="Fixture Detection", severity=7, host_name="api-fixture-host", mitre_tactic="Discovery", mitre_technique="T1082")
    try:
        async with SessionLocal() as session:
            row = await session.get(AgentRow, agent_id)
            row.hostname = "api-fixture-host"
            row.groups = json.dumps(["linux", "test"])
            row.os = "linux"
            row.architecture = "x86_64"
            await session.commit()
        await persist_events([event])
        await save_alert(alert)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            headers = {"X-API-Key": token}
            all_agents = await client.get("/api/v1/agents", headers=headers)
            filtered = await client.get("/api/v1/agents", headers=headers, params={"status": "never_connected", "group": "linux", "q": "fixture-host"})
            detail = await client.get(f"/api/v1/agents/{agent_id}", headers=headers)
            missing = await client.get("/api/v1/agents/no-such-agent", headers=headers)
        assert all_agents.status_code == 200
        assert any(a["agent_id"] == agent_id and a["active_key_count"] == 1 for a in all_agents.json())
        assert [a["agent_id"] for a in filtered.json()] == [agent_id]
        body = detail.json()
        assert body["agent_id"] == agent_id and body["os"] == "linux"
        assert body["keys"] and "key_hash" not in body["keys"][0]
        assert any(e["event_id"] == event_id for e in body["recent_events"])
        assert any(a["rule_name"] == "Fixture Detection" for a in body["recent_alerts"])
        assert missing.status_code == 404
    finally:
        await clean_agent(agent_id)
