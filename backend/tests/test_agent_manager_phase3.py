from datetime import datetime, timedelta, timezone
import json
import uuid
import os
from urllib.parse import urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import select

from app.alerts.store import AgentRow, SessionLocal, create_agent_record, engine, init_db
from app.engine.correlator import Correlator, load_rules
from app.engine.staleness import scan_once
from app.normalizer.decoders import decode_event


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
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/13", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest.mark.asyncio
async def test_staleness_transition_deduplicates_rearms_and_excludes_never_connected(redis_store):
    agent_id = f"p3-{uuid.uuid4().hex}"
    await create_agent_record(agent_id=agent_id, name="phase3 fixture", hostname="phase3-host", os_name="linux")
    try:
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            agent.last_seen = datetime.now(timezone.utc) - timedelta(hours=1)
            await session.commit()

        assert agent_id in await scan_once(redis_store, timeout_seconds=300)
        for _ in range(2):
            assert await scan_once(redis_store, timeout_seconds=300) == []
        _, fields = (await redis_store.xrange("stream:raw_events"))[0]
        envelope = json.loads(fields["payload"])
        event = decode_event(envelope["raw"])
        event.labels["ingest.agent_id"] = agent_id
        emitted = await Correlator(redis_store, load_rules()).evaluate(event)
        assert [(a.rule_id, a.severity, a.detected_tool) for a in emitted] == [("9101", 11, "agent-heartbeat-monitor")]

        # A healthy report clears the per-agent claim; a later stale transition alerts again.
        await redis_store.delete(f"agent:disconnected_alerted:{agent_id}")
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            agent.last_seen = datetime.now(timezone.utc)
            await session.commit()
        assert await scan_once(redis_store, timeout_seconds=300) == []
        async with SessionLocal() as session:
            agent = await session.get(AgentRow, agent_id)
            agent.last_seen = datetime.now(timezone.utc) - timedelta(hours=1)
            await session.commit()
        assert agent_id in await scan_once(redis_store, timeout_seconds=300)

        never_id = f"p3-never-{uuid.uuid4().hex}"
        await create_agent_record(agent_id=never_id, name="never connected")
        assert never_id not in await scan_once(redis_store, timeout_seconds=300)
    finally:
        async with SessionLocal() as session:
            for item in (agent_id, locals().get("never_id")):
                if item:
                    row = await session.get(AgentRow, item)
                    if row:
                        await session.delete(row)
            await session.commit()
        await redis_store.delete(f"agent:disconnected_alerted:{agent_id}")


@pytest.mark.asyncio
async def test_agent_disconnect_does_not_escalate_to_rule_9001(redis_store):
    event = decode_event({"agent_id": "health-fixture", "host": {"name": "health-fixture-host"}, "event": {"category": "agent", "action": "agent_disconnected", "outcome": "failure"}})
    alerts = await Correlator(redis_store, load_rules()).evaluate(event)
    assert [alert.rule_id for alert in alerts] == ["9101"]
