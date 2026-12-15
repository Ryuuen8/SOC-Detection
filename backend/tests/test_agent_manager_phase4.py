from __future__ import annotations

import json
import os
import uuid
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete, select

from app.alerts.store import AgentConfigRow, AgentRow, AgentTaskRow, ApiKeyRow, SessionLocal, create_agent_record, create_api_key_record, engine
from app.api.main import app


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
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/14", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest.mark.asyncio
async def test_agent_config_merge_and_strict_scope(redis_store):
    suffix = uuid.uuid4().hex[:10]
    admin_id, agent_a, agent_b = f"p4-admin-{suffix}", f"p4-a-{suffix}", f"p4-b-{suffix}"
    admin_key = await create_api_key_record(admin_id, "Phase 4 admin", is_admin=True)
    analyst_id = f"p4-analyst-{suffix}"
    analyst_key = await create_api_key_record(analyst_id, "Phase 4 analyst")
    _, key_a = await create_agent_record(agent_id=agent_a, name="Agent A", groups=["linux", "prod"], issue_key=True)
    _, key_b = await create_agent_record(agent_id=agent_b, name="Agent B", groups=["windows"], issue_key=True)
    async with SessionLocal() as session:
        previous_configs = list((await session.scalars(select(AgentConfigRow).where(
            ((AgentConfigRow.scope_type == "global") & (AgentConfigRow.scope_id == "default")) |
            ((AgentConfigRow.scope_type == "group") & AgentConfigRow.scope_id.in_(["linux", "prod"]))
        ))).all())
        saved_configs = [{"scope_type": row.scope_type, "scope_id": row.scope_id, "config_json": row.config_json,
                          "version": row.version, "updated_at": row.updated_at, "updated_by": row.updated_by}
                         for row in previous_configs]
    app.state.redis = redis_store
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            admin = {"X-API-Key": admin_key}
            headers_a, headers_b = {"X-API-Key": key_a}, {"X-API-Key": key_b}
            assert (await client.put("/api/v1/agent-config/global", headers=admin, json={"config": {"heartbeat_interval_seconds": 60, "collectors": {"process": True, "network": False}, "tags": ["base"]}})).status_code == 200
            assert (await client.put("/api/v1/agent-groups/linux/config", headers=admin, json={"config": {"batch_size": 250, "collectors": {"network": True}, "tags": ["linux"]}})).status_code == 200
            assert (await client.put("/api/v1/agent-groups/prod/config", headers=admin, json={"config": {"flush_interval_seconds": 5, "tags": ["prod"]}})).status_code == 200
            assert (await client.put(f"/api/v1/agents/{agent_a}/config", headers=admin, json={"config": {"heartbeat_interval_seconds": 20}})).status_code == 200
            own = await client.get(f"/api/v1/agents/{agent_a}/config", headers=headers_a)
            assert own.status_code == 200
            data = own.json()
            assert data["config"] == {"heartbeat_interval_seconds": 20, "batch_size": 250, "flush_interval_seconds": 5, "collectors": {"process": True, "network": True}, "tags": ["prod"]}
            assert data["etag"] and data["config_version"] == data["etag"]
            assert (await client.get(f"/api/v1/agents/{agent_b}/config", headers=headers_a)).status_code == 403
            group = await client.get("/api/v1/agent-groups/linux/config", headers={"X-API-Key": analyst_key})
            assert group.status_code == 200 and group.json()["config"]["batch_size"] == 250
            assert (await client.put(f"/api/v1/agents/{agent_b}/config", headers=headers_a, json={"config": {}})).status_code == 403
            assert (await client.patch(f"/api/v1/agents/{agent_a}", headers=admin, json={"is_active": False})).status_code == 200
            assert (await client.get(f"/api/v1/agents/{agent_a}/config", headers=headers_a)).status_code == 403
    finally:
        async with SessionLocal() as session:
            await session.execute(delete(AgentConfigRow).where(AgentConfigRow.scope_id.in_(["default", "linux", "prod", agent_a])))
            for values in saved_configs:
                session.add(AgentConfigRow(**values))
            await session.execute(delete(AgentTaskRow).where(AgentTaskRow.agent_id.in_([agent_a, agent_b])))
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_([admin_id, analyst_id, agent_a, agent_b])))
            await session.execute(delete(AgentRow).where(AgentRow.agent_id.in_([admin_id, analyst_id, agent_a, agent_b])))
            await session.commit()


@pytest.mark.asyncio
async def test_allowlisted_response_dispatch_and_agent_scoped_task_lifecycle(redis_store):
    suffix = uuid.uuid4().hex[:10]
    admin_id, agent_a, agent_b = f"p4-admin-{suffix}", f"p4-a-{suffix}", f"p4-b-{suffix}"
    admin_key = await create_api_key_record(admin_id, "Phase 4 admin", is_admin=True)
    _, key_a = await create_agent_record(agent_id=agent_a, name="Agent A", issue_key=True)
    _, key_b = await create_agent_record(agent_id=agent_b, name="Agent B", issue_key=True)
    app.state.redis = redis_store
    subscriber = redis_store.pubsub()
    await subscriber.subscribe(f"soc:agent:response:{agent_a}", "siem:active-response")
    # Wait for Redis to acknowledge both subscriptions before publishing.
    await subscriber.get_message(timeout=1)
    await subscriber.get_message(timeout=1)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            admin, headers_a, headers_b = {"X-API-Key": admin_key}, {"X-API-Key": key_a}, {"X-API-Key": key_b}
            created = await client.post(f"/api/v1/agents/{agent_a}/actions", headers=admin, json={"action": "block_ip", "parameters": {"ip": "8.8.8.8", "ttl_seconds": 1200}, "alert_id": "alert-fixture"})
            assert created.status_code == 201
            task = created.json()
            assert task["status"] == "pending" and task["parameters"]["ip"] == "8.8.8.8"
            message = await subscriber.get_message(ignore_subscribe_messages=True, timeout=1)
            assert message and json.loads(message["data"])["task_id"] == task["task_id"]
            assert await subscriber.get_message(ignore_subscribe_messages=True, timeout=1)
            bad_action = await client.post(f"/api/v1/agents/{agent_a}/actions", headers=admin, json={"action": "exec_shell", "parameters": {"command": "id"}})
            bad_ip = await client.post(f"/api/v1/agents/{agent_a}/actions", headers=admin, json={"action": "block_ip", "parameters": {"ip": "not-an-ip"}})
            private_ip = await client.post(f"/api/v1/agents/{agent_a}/actions", headers=admin, json={"action": "block_ip", "parameters": {"ip": "127.0.0.1"}})
            assert bad_action.status_code == bad_ip.status_code == private_ip.status_code == 422
            assert (await client.get(f"/api/v1/agents/{agent_a}/actions/pending", headers=headers_b)).status_code == 403
            pending = await client.get(f"/api/v1/agents/{agent_a}/actions/pending", headers=headers_a)
            assert pending.status_code == 200 and pending.json()[0]["status"] == "dispatched"
            assert (await client.post(f"/api/v1/agents/{agent_a}/actions/{task['task_id']}/ack", headers=headers_b, json={"status": "completed"})).status_code == 403
            ack = await client.post(f"/api/v1/agents/{agent_a}/actions/{task['task_id']}/ack", headers=headers_a, json={"status": "acknowledged", "result_message": "accepted"})
            done = await client.post(f"/api/v1/agents/{agent_a}/actions/{task['task_id']}/ack", headers=headers_a, json={"status": "completed", "result_message": "rule installed"})
            assert ack.status_code == done.status_code == 200
            assert done.json()["status"] == "completed" and done.json()["acknowledged_at"] and done.json()["completed_at"]
            history = await client.get(f"/api/v1/agents/{agent_a}/actions", headers=admin)
            assert history.status_code == 200 and history.json()[0]["result_message"] == "rule installed"
    finally:
        await subscriber.unsubscribe()
        await subscriber.aclose()
        async with SessionLocal() as session:
            await session.execute(delete(AgentTaskRow).where(AgentTaskRow.agent_id.in_([agent_a, agent_b])))
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_([admin_id, agent_a, agent_b])))
            await session.execute(delete(AgentRow).where(AgentRow.agent_id.in_([admin_id, agent_a, agent_b])))
            await session.commit()
        await redis_store.delete(f"agent:tasks:{agent_a}")
