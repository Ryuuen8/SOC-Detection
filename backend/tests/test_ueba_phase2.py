from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete

from app.alerts.store import AgentRow, ApiKeyRow, SessionLocal, create_api_key_record, engine, init_db
from app.api.main import app
from app.engine.correlator import Correlator, load_rules
from app.normalizer.decoders import decode_event
from app.schemas.events import SecurityEvent
from app.ueba.baseline import MIN_BASELINE_EVENTS, stats_key


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/13", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def event(category: str, **fields) -> SecurityEvent:
    values = {"event.category": category, "timestamp": datetime.now(timezone.utc)}
    values.update(fields)
    return decode_event(values)


@pytest.mark.asyncio
async def test_learning_period_suppresses_first_time_seen_alerts(redis_store):
    engine_instance = Correlator(redis_store, load_rules())
    for index in range(MIN_BASELINE_EVENTS - 1):
        alerts = await engine_instance.evaluate(event(
            "authentication",
            **{
                "event.outcome": "success",
                "user.name": "ueba-learning-user",
                "host.name": "usual-host",
                "source.ip": "198.51.100.10",
            },
        ))
        assert not any(alert.rule_id == "9301" for alert in alerts)

    alerts = await engine_instance.evaluate(event(
        "authentication",
        **{
            "event.outcome": "success",
            "user.name": "ueba-learning-user",
            "host.name": "learning-period-new-host",
            "source.ip": "198.51.100.11",
        },
    ))
    assert not any(alert.rule_id == "9301" for alert in alerts)
    profile = await redis_store.get("ueba:events:user:ueba-learning-user")
    assert int(profile or 0) == MIN_BASELINE_EVENTS
    await engine_instance.evaluate(event(
        "authentication",
        **{
            "event.outcome": "success",
            "user.name": "ueba-learning-user",
            "host.name": "usual-host",
            "source.ip": "198.51.100.10",
        },
    ))
    alerts = await engine_instance.evaluate(event(
        "authentication",
        **{
            "event.outcome": "success",
            "user.name": "ueba-learning-user",
            "host.name": "new-host",
            "source.ip": "198.51.100.99",
        },
    ))
    anomaly = next(alert for alert in alerts if alert.rule_id == "9301")
    assert anomaly.detected_tool == "ueba-baseline-engine"
    assert anomaly.ueba["anomaly_type"] == "first_time_seen"
    assert anomaly.ueba["risk_score"] >= 20
    assert await redis_store.zcard("ueba:risk:user:ueba-learning-user") >= 2


@pytest.mark.asyncio
async def test_hourly_three_sigma_spike_triggers_rule_9302(redis_store):
    hostname = "ueba-volume-host"
    key = stats_key("outbound_bytes_per_hour", "host", hostname)
    hour = int(datetime.now(timezone.utc).timestamp() // 3600)
    await redis_store.hset(key, mapping={"bucket": hour, "count": 49, "mean": 10, "m2": 16, "n": 5})
    engine_instance = Correlator(redis_store, load_rules())

    alerts = await engine_instance.evaluate(event(
        "network",
        **{
            "host.name": hostname,
            "user.name": "ueba-volume-user",
            "network.bytes_sent": 1,
        },
    ))
    anomaly = next(alert for alert in alerts if alert.rule_id == "9302")
    assert anomaly.detected_tool == "ueba-baseline-engine"
    assert anomaly.ueba["z_score"] > 3
    assert anomaly.ueba["baseline_mean"] == 10
    assert anomaly.ueba["observed_value"] == 50


@pytest.mark.asyncio
async def test_ueba_rbac_and_entity_reset(redis_store):
    await engine.dispose()
    await init_db()
    suffix = uuid.uuid4().hex[:10]
    analyst_id, admin_id = f"ueba-analyst-{suffix}", f"ueba-admin-{suffix}"
    analyst_key = await create_api_key_record(analyst_id, "UEBA analyst")
    admin_key = await create_api_key_record(admin_id, "UEBA admin", is_admin=True)
    previous_redis = getattr(app.state, "redis", None)
    app.state.redis = redis_store
    try:
        await redis_store.sadd("ueba:seen:user_hosts:reset-user", "host-a")
        await redis_store.zadd("ueba:risk:user:reset-user", {"seed|5": datetime.now(timezone.utc).timestamp()})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            analyst = {"X-API-Key": analyst_key}
            admin = {"X-API-Key": admin_key}
            top_risk = await client.get("/api/v1/ueba/entities/top-risk", headers=analyst)
            assert top_risk.status_code == 200
            assert (await client.get("/api/v1/ueba/entities/user/reset-user", headers=analyst)).status_code == 200
            assert (await client.post("/api/v1/ueba/entities/user/reset-user/reset", headers=analyst)).status_code == 403
            response = await client.post("/api/v1/ueba/entities/user/reset-user/reset", headers=admin)
            assert response.status_code == 200
            assert await redis_store.exists("ueba:risk:user:reset-user") == 0
            assert await redis_store.sismember("ueba:seen:user_hosts:reset-user", "host-a") == 0
    finally:
        app.state.redis = previous_redis
        async with SessionLocal() as session:
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_([analyst_id, admin_id])))
            await session.execute(delete(AgentRow).where(AgentRow.agent_id.in_([analyst_id, admin_id])))
            await session.commit()
        await engine.dispose()
