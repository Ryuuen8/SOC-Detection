from __future__ import annotations

import json
import os
import uuid
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis
from sqlalchemy import delete, or_, select

from app.alerts.store import AlertEventRow, AlertRow, AgentRow, ApiKeyRow, NormalizedEventRow, SessionLocal, create_api_key_record, engine, init_db, persist_events, save_alert
from app.api.main import app
from app.enrichment.ioc_feeds import add_ioc
from app.enrichment.ip_tracker import classify_and_enrich_ip, classify_ip, enrich_event
from app.engine.correlator import Correlator, load_rules
from app.schemas.events import SecurityEvent


@pytest_asyncio.fixture(autouse=True)
async def database():
    await engine.dispose()
    await init_db()
    yield
    await engine.dispose()


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/11", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    prior = getattr(app.state, "redis", None)
    app.state.redis = client
    yield client
    app.state.redis = prior
    await client.flushdb()
    await client.aclose()


def test_rfc1918_addresses_are_internal():
    for value in ("10.10.10.5", "192.168.1.50", "172.16.2.4", "127.0.0.1", "169.254.4.1"):
        result = classify_ip(value)
        assert result["scope"] in {"private", "loopback", "link_local"}
        assert result["is_public"] is False
        assert result["reputation"] == "internal"
        assert result["is_ioc"] is False


@pytest.mark.asyncio
async def test_ioc_api_enrichment_rule_elevation_and_rbac(redis_store):
    suffix = uuid.uuid4().hex[:10]
    analyst_id, admin_id = f"ip-stage1-analyst-{suffix}", f"ip-stage1-admin-{suffix}"
    async with SessionLocal() as session:
        ip_events = select(NormalizedEventRow.event_id).where(or_(NormalizedEventRow.source_ip == "198.51.100.88", NormalizedEventRow.destination_ip == "198.51.100.88"))
        ip_alerts = select(AlertRow.alert_id).where(AlertRow.source_ip == "198.51.100.88")
        await session.execute(delete(AlertEventRow).where(or_(AlertEventRow.event_id.in_(ip_events), AlertEventRow.alert_id.in_(ip_alerts))))
        await session.execute(delete(AlertRow).where(AlertRow.alert_id.in_(ip_alerts)))
        await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id.in_(ip_events)))
        await session.commit()
    analyst_key = await create_api_key_record(analyst_id, "Stage 1 analyst")
    admin_key = await create_api_key_record(admin_id, "Stage 1 admin", is_admin=True)
    event = None
    ioc_alert = None
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            added = await client.post("/api/v1/intel/iocs", headers={"X-API-Key": admin_key}, json={"ip": "198.51.100.88", "feed": "threatfox", "threat_type": "botnet_cc", "malware_family": "CobaltStrike", "confidence": 90})
            assert added.status_code == 201
            assert (await client.post("/api/v1/intel/iocs", headers={"X-API-Key": analyst_key}, json={"ip": "198.51.100.89", "feed": "test", "threat_type": "c2"})).status_code == 403
            lookup = await client.get("/api/v1/intel/ip/198.51.100.88", headers={"X-API-Key": analyst_key})
            assert lookup.status_code == 200
            assert lookup.json()["is_ioc"] is True
            assert lookup.json()["reputation"] == "malicious"
            assert lookup.json()["malware_family"] == "CobaltStrike"
            assert (await client.get("/api/v1/intel/ip/not-an-ip", headers={"X-API-Key": analyst_key})).status_code == 422
            listed = await client.get("/api/v1/intel/iocs?search=CobaltStrike", headers={"X-API-Key": analyst_key})
            assert listed.status_code == 200 and listed.json()["total"] == 1

        event = SecurityEvent.model_validate({"host": {"name": "stage1-host"}, "source": {"ip": "198.51.100.88"}, "destination": {"ip": "10.10.10.5"}, "event.category": "network", "event.outcome": "success"})
        await enrich_event(event, redis_store)
        assert event.enrichment["source_ip"]["is_ioc"] is True
        assert event.enrichment["source_ip"]["reputation"] == "malicious"
        assert event.enrichment["destination_ip"]["scope"] == "private"

        engine_instance = Correlator(redis_store, load_rules())
        alerts = await engine_instance.evaluate(event)
        ioc_alert = next(alert for alert in alerts if alert.rule_number == 9201)
        assert ioc_alert.detected_tool == "CobaltStrike"
        assert ioc_alert.ioc_matched is True
        assert ioc_alert.severity == 15  # Rule 9201 starts high and IOC elevation moves it one level.
        destination_event = SecurityEvent.model_validate({"source": {"ip": "10.10.10.7"}, "destination": {"ip": "198.51.100.88"}, "event.category": "dns"})
        await enrich_event(destination_event, redis_store)
        destination_alerts = await Correlator(redis_store, load_rules()).evaluate(destination_event)
        assert any(alert.rule_number == 9201 and alert.detected_tool == "CobaltStrike" for alert in destination_alerts)
        await persist_events([event])
        await save_alert(ioc_alert)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            sighting = await client.get("/api/v1/intel/ip/198.51.100.88", headers={"X-API-Key": analyst_key})
        assert sighting.json()["alert_count"] == 1
        assert sighting.json()["event_count"] == 1
        assert sighting.json()["associated_hosts"] == ["stage1-host"]

        medium_event = event.model_copy(deep=True)
        medium = Correlator._alert({"rule_id": "7777", "severity": 7, "name": "Medium fixture"}, medium_event, [event.event_id])
        assert medium.severity == 11 and medium.ioc_matched is True

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            deleted = await client.delete("/api/v1/intel/iocs/198.51.100.88", headers={"X-API-Key": admin_key})
            assert deleted.status_code == 204
    finally:
        async with SessionLocal() as session:
            if ioc_alert is not None:
                await session.execute(delete(AlertEventRow).where(AlertEventRow.alert_id == ioc_alert.alert_id))
                await session.execute(delete(AlertRow).where(AlertRow.alert_id == ioc_alert.alert_id))
            if event is not None:
                await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id == event.event_id))
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id.in_([analyst_id, admin_id])))
            await session.execute(delete(AgentRow).where(AgentRow.agent_id.in_([analyst_id, admin_id])))
            await session.commit()


@pytest.mark.asyncio
async def test_ioc_lookup_is_constant_key_and_metadata_roundtrips(redis_store):
    item = await add_ioc(redis_store, "203.0.113.41", feed="custom", threat_type="c2", malware_family="Fixture")
    assert json.loads(await redis_store.get("ioc:ip:203.0.113.41")) == item
    enriched = await classify_and_enrich_ip("203.0.113.41", redis_store)
    assert enriched["is_ioc"] is True and enriched["malware_family"] == "Fixture"
