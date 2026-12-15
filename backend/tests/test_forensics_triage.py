from __future__ import annotations

import uuid
import os
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete

from app.alerts.store import AlertRow, ApiKeyRow, NormalizedEventRow, SessionLocal, create_api_key_record
from app.api.main import app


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
async def test_triage_lifecycle_forensics_and_search(redis_store):
    suffix = uuid.uuid4().hex[:10]
    admin_id, analyst_id = f"forensics-admin-{suffix}", f"forensics-analyst-{suffix}"
    admin_key = await create_api_key_record(admin_id, "Forensics admin", is_admin=True)
    analyst_key = await create_api_key_record(analyst_id, "Forensics analyst")
    # An ordinary analyst key has SOC read access but no SOC write scope.
    app.state.redis = redis_store
    alert_id, event_id = str(uuid.uuid4()), str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        session.add(AlertRow(alert_id=alert_id, timestamp=now, rule_id="2001", rule_number=2001, rule_name="Port scan", severity=8, description="scan", mitre_tactic="Reconnaissance", mitre_technique="T1046", source_ip="198.51.100.2", host_name="lab-host", user_name="analyst", status="open", detected_tool="nmap", references="[]", correlated_rule_ids="[]", mitre_techniques="[]", matched_events="[]", enrichment="{}", ioc_matched=False))
        payload = {"event_id": event_id, "timestamp": now.isoformat(), "host": {"name": "lab-host"}, "source": {"ip": "198.51.100.2"}, "destination": {"ip": "203.0.113.9", "port": 443}, "process": {"name": "curl", "parent_name": "bash", "command_line": "curl https://example.test"}, "event_category": "process", "event_outcome": "success"}
        session.add(NormalizedEventRow(event_id=event_id, timestamp=now, source_ip="198.51.100.2", destination_ip="203.0.113.9", destination_port=443, process_command_line="curl https://example.test", host_name="lab-host", user_name="analyst", event_category="process", event_outcome="success", event_payload=__import__("json").dumps(payload), raw_log="curl https://example.test"))
        await session.commit()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            path = f"/api/v1/alerts/{alert_id}/triage"
            assert (await client.patch(path, headers={"X-API-Key": analyst_key}, json={"triage_status": "investigating"})).status_code == 403
            response = await client.patch(path, headers={"X-API-Key": admin_key}, json={"triage_status": "investigating", "note": "Reviewing process chain"})
            assert response.status_code == 200
            assert response.json()["assigned_to"] == "Forensics admin"
            assert response.json()["triage_notes"][0]["note"] == "Reviewing process chain"
            assert (await client.post("/api/v1/alerts/bulk-triage", headers={"X-API-Key": admin_key}, json={"alert_ids": [alert_id], "triage_status": "closed"})).json()["updated"] == 1
            context = await client.get(f"/api/v1/forensics/alerts/{alert_id}/context", headers={"X-API-Key": analyst_key})
            assert context.status_code == 200
            assert context.json()["timeline"] and context.json()["process_tree"][0]["name"] == "curl"
            assert context.json()["network_peers"]
            result = await client.get("/api/v1/forensics/search", params={"q": "example.test"}, headers={"X-API-Key": analyst_key})
            assert result.status_code == 200 and event_id == result.json()["events"][0]["event_id"]
    finally:
        async with SessionLocal() as session:
            await session.execute(delete(AlertRow).where(AlertRow.alert_id == alert_id))
            await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id == event_id))
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_([admin_id, analyst_id])))
            await session.commit()
