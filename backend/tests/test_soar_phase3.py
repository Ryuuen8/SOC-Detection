from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete, select

from app.alerts.store import (
    AgentRow,
    AgentTaskRow,
    AlertRow,
    ApiKeyRow,
    NormalizedEventRow,
    PlaybookRunRow,
    SessionLocal,
    create_api_key_record,
    engine,
    init_db,
    save_alert,
)
from app.api.main import app
from app.schemas.events import Alert
from app.soar.runner import trigger_alert_playbooks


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
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/12", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest.mark.asyncio
async def test_killchain_run_requires_admin_approval_and_report_includes_audit(redis_store):
    suffix = uuid.uuid4().hex[:10]
    agent_id, host = f"soar-agent-{suffix}", f"soar-host-{suffix}"
    analyst_id, admin_id = f"soar-analyst-{suffix}", f"soar-admin-{suffix}"
    analyst_key = await create_api_key_record(analyst_id, "SOAR analyst")
    admin_key = await create_api_key_record(admin_id, "SOAR admin", is_admin=True)
    alert_id, event_id = str(uuid.uuid4()), str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    alert = Alert(
        alert_id=alert_id,
        timestamp=now,
        rule_id="9001",
        rule_number=9001,
        rule_name="Cross-tactic kill chain",
        severity=15,
        description="Correlated high-confidence activity.",
        mitre_tactic="Multiple",
        mitre_technique="T1078",
        source_ip="8.8.8.8",
        host_name=host,
        detected_tool="ueba-baseline-engine",
    )
    previous_redis = getattr(app.state, "redis", None)
    app.state.redis = redis_store
    try:
        async with SessionLocal() as session:
            session.add(AgentRow(agent_id=agent_id, name="SOAR test agent", hostname=host, is_active=True))
            await session.commit()
        await save_alert(alert)
        runs = await trigger_alert_playbooks(redis_store, alert)
        run = next(item for item in runs if item.playbook_id == "killchain_containment")
        assert run.status == "pending_approval"
        async with SessionLocal() as session:
            task_actions = list((await session.scalars(select(AgentTaskRow.action).where(AgentTaskRow.alert_id == alert_id))).all())
        assert "collect_diagnostics" in task_actions
        assert "isolate_host" not in task_actions

        payload = {
            "event_id": event_id,
            "timestamp": now.isoformat(),
            "host": {"name": host},
            "source": {"ip": "8.8.8.8"},
            "process": {"name": "powershell.exe", "parent_name": "explorer.exe", "command_line": "powershell.exe -NoProfile"},
            "event_category": "process",
            "event_outcome": "success",
        }
        async with SessionLocal() as session:
            session.add(NormalizedEventRow(
                event_id=event_id,
                timestamp=now,
                source_ip="8.8.8.8",
                host_name=host,
                user_name="analyst",
                event_category="process",
                event_outcome="success",
                event_payload=json.dumps(payload),
                raw_log="powershell process",
            ))
            await session.commit()

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            headers_analyst = {"X-API-Key": analyst_key}
            headers_admin = {"X-API-Key": admin_key}
            listed = await client.get("/api/v1/soar/playbooks", headers=headers_analyst)
            assert listed.status_code == 200
            assert {item["id"] for item in listed.json()} >= {"killchain_containment", "malicious_ioc_block", "ueba_volume_spike"}
            assert (await client.post(f"/api/v1/soar/runs/{run.run_id}/approve", headers=headers_analyst)).status_code == 403
            report = await client.get(f"/api/v1/reports/alerts/{alert_id}?format=markdown", headers=headers_analyst)
            assert report.status_code == 200
            assert "Rule 9001" in report.text
            assert "ueba-baseline-engine" in report.text
            assert "Key Timeline Events" in report.text
            assert "pending_approval" in report.text
            assert "powershell.exe" in report.text
            json_report = await client.get(f"/api/v1/reports/alerts/{alert_id}?format=json", headers=headers_analyst)
            assert json_report.status_code == 200
            assert json_report.json()["executive_summary"]["detected_tool"] == "ueba-baseline-engine"
            assert json_report.json()["forensics"]["timeline"]
            pubsub = redis_store.pubsub()
            await pubsub.subscribe(f"soc:agent:response:{agent_id}")
            await pubsub.get_message(ignore_subscribe_messages=True, timeout=0.1)
            approved = await client.post(f"/api/v1/soar/runs/{run.run_id}/approve", headers=headers_admin)
            assert approved.status_code == 200
            assert approved.json()["status"] == "completed"
            messages = [
                await pubsub.get_message(ignore_subscribe_messages=True, timeout=1)
                for _ in range(2)
            ]
            await pubsub.aclose()
            assert {json.loads(message["data"])["action"] for message in messages if message} == {"block_ip", "isolate_host"}
        async with SessionLocal() as session:
            actions = list((await session.scalars(select(AgentTaskRow.action).where(AgentTaskRow.alert_id == alert_id))).all())
        assert actions.count("block_ip") == 1
        assert actions.count("isolate_host") == 1
        assert await redis_store.llen(f"agent:tasks:{agent_id}") == 3
    finally:
        app.state.redis = previous_redis
        async with SessionLocal() as session:
            await session.execute(delete(PlaybookRunRow).where(PlaybookRunRow.alert_id == alert_id))
            await session.execute(delete(AgentTaskRow).where(AgentTaskRow.alert_id == alert_id))
            await session.execute(delete(AlertRow).where(AlertRow.alert_id == alert_id))
            await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id == event_id))
            await session.execute(delete(AgentRow).where(AgentRow.agent_id == agent_id))
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_([analyst_id, admin_id])))
            await session.commit()


@pytest.mark.asyncio
async def test_malicious_ioc_playbook_skips_rfc1918_block(redis_store, monkeypatch):
    suffix = uuid.uuid4().hex[:10]
    alert_id = str(uuid.uuid4())
    alert = Alert(
        alert_id=alert_id,
        rule_id="9201",
        rule_number=9201,
        rule_name="Malicious source IP",
        severity=12,
        mitre_tactic="Command and Control",
        mitre_technique="T1071",
        source_ip="192.168.1.50",
        host_name=f"ioc-host-{suffix}",
        enrichment={"source_ip": {"is_ioc": True}},
    )
    previous_redis = getattr(app.state, "redis", None)
    app.state.redis = redis_store
    monkeypatch.delenv("SOAR_ALLOW_PRIVATE_IP_BLOCK", raising=False)
    monkeypatch.delenv("SOAR_WEBHOOK_URL", raising=False)
    try:
        await save_alert(alert)
        runs = await trigger_alert_playbooks(redis_store, alert)
        run = next(item for item in runs if item.playbook_id == "malicious_ioc_block")
        assert run.status == "skipped"
        steps = json.loads(run.steps_log_json)
        guarded = next(step for step in steps if step["action"] == "block_ip")
        assert guarded["status"] == "skipped"
        assert guarded["output"]["ip"] == "192.168.1.50"
        async with SessionLocal() as session:
            assert not list((await session.scalars(select(AgentTaskRow).where(AgentTaskRow.alert_id == alert_id))).all())
    finally:
        app.state.redis = previous_redis
        async with SessionLocal() as session:
            await session.execute(delete(PlaybookRunRow).where(PlaybookRunRow.alert_id == alert_id))
            await session.execute(delete(AlertRow).where(AlertRow.alert_id == alert_id))
            await session.commit()
