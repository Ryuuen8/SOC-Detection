from __future__ import annotations

import asyncio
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

from app.alerts.store import AlertEventRow, AlertRow, ApiKeyRow, NormalizedEventRow, SessionLocal, create_api_key_record, ensure_bootstrap_key, events_for_alert, get_api_key, hash_api_key, init_db, list_alerts, persist_events, save_alert, engine as database_engine
from app.api.main import app as service_app
from app.core import security
from app.engine.correlator import Correlator
from app.engine.registry import RuleRegistry
from app.normalizer.decoders import decode_event
from app.schemas.events import Alert, SecurityEvent
from app.workers import stream_worker


def auth_event(ip: str, user: str, host: str = "dc01", outcome: str = "failure") -> dict:
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "host": {"name": host, "os": "windows"}, "source": {"ip": ip}, "user": {"name": user}, "event": {"category": "authentication", "outcome": outcome}}


@pytest_asyncio.fixture
async def redis_store():
    configured_url = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured_url)
    test_url = urlunsplit((parts.scheme, parts.netloc, "/15", parts.query, parts.fragment))
    client = redis.from_url(test_url, decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest_asyncio.fixture(autouse=True)
async def database():
    # AsyncEngine's pool must not carry asyncpg connections across pytest loops
    # after CLI integration tests have disposed/recreated the shared engine.
    await database_engine.dispose()
    await init_db()
    try:
        yield
    finally:
        await database_engine.dispose()


async def remove_event_ids(event_ids: list[str]) -> None:
    async with SessionLocal() as session:
        alert_ids = list((await session.scalars(select(AlertEventRow.alert_id).where(AlertEventRow.event_id.in_(event_ids)))).all())
        await session.execute(delete(AlertEventRow).where(AlertEventRow.event_id.in_(event_ids)))
        if alert_ids:
            await session.execute(delete(AlertRow).where(AlertRow.alert_id.in_(alert_ids)))
        await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id.in_(event_ids)))
        await session.commit()


@pytest.mark.asyncio
async def test_hydra_ssh_burst_fires_single_host_rule(redis_store):
    engine = Correlator(redis_store)
    fired = []
    for index in range(5):
        raw = f"Nov 19 12:00:0{index} edge01 sshd[42]: Failed password for root from 198.51.100.77 port 4444 ssh2"
        event = decode_event(raw)
        event.timestamp = datetime.now(timezone.utc)
        fired.extend(await engine.evaluate(event))
    assert any(alert.rule_id == "1001" for alert in fired)
    assert any(alert.mitre_technique == "T1110.001" for alert in fired)
    assert await redis_store.xlen(stream_worker.ALERT_STREAM) == 1


@pytest.mark.asyncio
async def test_password_spray_and_success_escalation(redis_store):
    engine = Correlator(redis_store)
    fired = []
    for index in range(10):
        fired.extend(await engine.evaluate(decode_event(auth_event("203.0.113.9", f"employee{index % 4}"))))
    spray = next(alert for alert in fired if alert.rule_id == "1002")
    assert spray.severity == 11
    alerts = await engine.evaluate(decode_event(auth_event("203.0.113.9", "employee2", outcome="success")))
    critical = next(alert for alert in alerts if alert.rule_id == "1004")
    assert critical.severity == 15


def test_accepted_password_syslog_decodes_success():
    decoded = decode_event("Nov 19 12:00:05 edge01 sshd[42]: Accepted password for root from 198.51.100.77 port 4444 ssh2")
    assert decoded.host.name == "edge01"
    assert decoded.source.ip == "198.51.100.77"
    assert decoded.user.name == "root"
    assert decoded.event_category == "authentication"
    assert decoded.event_outcome == "success"
    assert decoded.event_action == "ssh_login_success"


@pytest.mark.asyncio
async def test_success_correlation_only_primed_by_brute_force_rules(redis_store):
    engine = Correlator(redis_store)
    for path in ("/.env", "/.git/config", "/backup.zip"):
        await engine.evaluate(decode_event({"source": {"ip": "198.51.100.90"}, "user": {"name": "root"}, "http": {"path": path, "status_code": 404}, "event": {"category": "web"}}))

    success = decode_event("Nov 19 12:00:05 edge01 sshd[42]: Accepted password for root from 198.51.100.90 port 4444 ssh2")
    assert success.event_outcome == "success"
    assert not any(alert.rule_id == "1004" for alert in await engine.evaluate(success))

    for index in range(5):
        await engine.evaluate(decode_event(f"Nov 19 12:00:0{index} edge01 sshd[42]: Failed password for root from 198.51.100.91 port 4444 ssh2"))
    success = decode_event("Nov 19 12:00:05 edge01 sshd[42]: Accepted password for root from 198.51.100.91 port 4444 ssh2")
    alerts = await engine.evaluate(success)
    assert any(alert.rule_id == "1004" and alert.severity == 15 for alert in alerts)


@pytest.mark.asyncio
async def test_netexec_distributed_failures_and_cidr_allowlist(redis_store):
    engine = Correlator(redis_store, allowlist=["192.0.2.0/24"])
    allowed_alerts = []
    for _ in range(20):
        allowed_alerts.extend(await engine.evaluate(decode_event(auth_event("192.0.2.25", "administrator"))))
    assert allowed_alerts == []
    fired = []
    for index in range(15):
        fired.extend(await engine.evaluate(decode_event(auth_event(f"198.51.100.{index % 4 + 1}", "svc-backup", "fileserver"))))
    assert any(alert.rule_id == "1003" for alert in fired)


@pytest.mark.asyncio
async def test_windows_event_xml_and_json_normalize_logon_fields():
    xml = '<Event><System><EventID>4625</EventID><Computer>WIN-DC</Computer><TimeCreated SystemTime="2026-11-19T10:00:00Z"/></System><EventData><Data Name="TargetUserName">alice</Data><Data Name="IpAddress">203.0.113.8</Data><Data Name="LogonType">10</Data></EventData></Event>'
    decoded = decode_event(xml)
    assert decoded.event_code == "4625"
    assert decoded.event_outcome == "failure"
    assert decoded.logon_type == "10"
    assert decoded.host.name == "WIN-DC"
    json_event = decode_event({"EventID": 4624, "TargetUserName": "alice", "IpAddress": "203.0.113.8", "LogonType": 3})
    assert json_event.event_outcome == "success"
    assert json_event.logon_type == "3"


@pytest.mark.asyncio
async def test_pending_raw_events_are_claimed_and_processed_after_worker_restart(redis_store, monkeypatch):
    await stream_worker.initialize_streams(redis_store)
    event_id = str(uuid.uuid4())
    event = auth_event("198.51.100.210", "recovery-user", "recovery-host")
    event["event_id"] = event_id
    envelope = {"transport": "http", "agent_id": "restart-test", "source_name": "restart test", "raw": json.dumps(event)}
    stream_id = await redis_store.xadd(stream_worker.RAW_EVENT_STREAM, {"payload": json.dumps(envelope)})
    claimed_by_dead_worker = await redis_store.xreadgroup(stream_worker.RAW_GROUP, "dead-worker", {stream_worker.RAW_EVENT_STREAM: ">"}, count=1)
    assert claimed_by_dead_worker[0][1][0][0] == stream_id
    assert await redis_store.xlen(stream_worker.RAW_EVENT_STREAM) == 1
    monkeypatch.setattr(stream_worker, "CLAIM_IDLE_MS", 0)
    worker = asyncio.create_task(stream_worker.run_raw_worker(redis_store, Correlator(redis_store), "restarted-worker"))
    try:
        for _ in range(100):
            pending = await redis_store.xpending_range(stream_worker.RAW_EVENT_STREAM, stream_worker.RAW_GROUP, "-", "+", 10)
            if not pending:
                break
            await asyncio.sleep(0.05)
        assert await redis_store.xlen(stream_worker.RAW_EVENT_STREAM) == 0
        assert not await redis_store.xpending_range(stream_worker.RAW_EVENT_STREAM, stream_worker.RAW_GROUP, "-", "+", 10)
        async with SessionLocal() as session:
            stored = await session.get(NormalizedEventRow, event_id)
        assert stored is not None
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
        await remove_event_ids([event_id])


@pytest.mark.asyncio
async def test_malformed_stream_record_is_dead_lettered(redis_store):
    await stream_worker.initialize_streams(redis_store)
    await redis_store.xadd(stream_worker.RAW_EVENT_STREAM, {"payload": "{malformed"})
    worker = asyncio.create_task(stream_worker.run_raw_worker(redis_store, Correlator(redis_store), "dlq-test-worker"))
    try:
        for _ in range(100):
            if await redis_store.xlen(stream_worker.DEAD_LETTER_STREAM):
                break
            await asyncio.sleep(0.05)
        dead = await redis_store.xrange(stream_worker.DEAD_LETTER_STREAM)
        assert dead
        assert dead[0][1]["error"]
        assert not await redis_store.xpending_range(stream_worker.RAW_EVENT_STREAM, stream_worker.RAW_GROUP, "-", "+", 10)
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)


def _rule_yaml(threshold: int) -> str:
    return f'''rules:
  - rule_id: "reload-test"
    name: Reload behavior test
    severity: 8
    selection: {{event.category: authentication, event.outcome: failure}}
    timeframe: 60
    group_by: [source.ip]
    threshold: {threshold}
'''


@pytest.mark.asyncio
async def test_rule_watcher_hot_reloads_and_keeps_last_good_rules_on_invalid_yaml(tmp_path, redis_store):
    rule_file = tmp_path / "reload.yml"
    rule_file.write_text(_rule_yaml(5), encoding="utf-8")
    registry = RuleRegistry(tmp_path)
    await registry.load_initial()
    engine = Correlator(redis_store, registry.engine_rules)
    watcher = asyncio.create_task(registry.watch(engine.set_rules))
    try:
        await asyncio.sleep(0.1)
        rule_file.write_text(_rule_yaml(2), encoding="utf-8")
        for _ in range(100):
            if registry.snapshot[0].threshold == 2:
                break
            await asyncio.sleep(0.05)
        assert registry.snapshot[0].threshold == 2
        assert engine.rules[0]["threshold"] == 2
        results = []
        results.extend(await engine.evaluate(decode_event(auth_event("203.0.113.140", "user-a"))))
        results.extend(await engine.evaluate(decode_event(auth_event("203.0.113.140", "user-b"))))
        assert any(alert.rule_id == "reload-test" for alert in results)

        good_snapshot = registry.snapshot
        rule_file.write_text("rules: [broken", encoding="utf-8")
        for _ in range(100):
            if registry.last_error:
                break
            await asyncio.sleep(0.05)
        assert registry.last_error
        assert registry.snapshot == good_snapshot
        assert engine.rules[0]["threshold"] == 2
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)


@pytest.mark.asyncio
async def test_alerts_and_rules_require_api_key(redis_store, tmp_path):
    token = await create_api_key_record("read-test", "read test agent")
    rules_file = tmp_path / "read.yml"
    rules_file.write_text(_rule_yaml(1), encoding="utf-8")
    registry = RuleRegistry(tmp_path)
    await registry.load_initial()
    prior_state = {name: getattr(service_app.state, name, None) for name in ("redis", "rule_registry")}
    service_app.state.redis = redis_store
    service_app.state.rule_registry = registry
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service_app), base_url="http://test") as client:
            assert (await client.get("/api/v1/alerts")).status_code == 401
            assert (await client.get("/api/v1/rules")).status_code == 401
            headers = {"X-API-Key": token}
            assert (await client.get("/api/v1/alerts", headers=headers)).status_code == 200
            rules_response = await client.get("/api/v1/rules", headers=headers)
            assert rules_response.status_code == 200
            assert rules_response.json()[0]["rule_id"] == "reload-test"
    finally:
        for name, value in prior_state.items():
            if value is None:
                service_app.state._state.pop(name, None)
            else:
                setattr(service_app.state, name, value)
        async with SessionLocal() as session:
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.key_hash == hash_api_key(token)))
            await session.commit()


@pytest.mark.asyncio
async def test_http_access_telemetry_records_query_string_and_statuses(redis_store):
    prior_redis = getattr(service_app.state, "redis", None)
    service_app.state.redis = redis_store
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service_app), base_url="http://test") as client:
            assert (await client.get("/api/v1/missing?probe=1")).status_code == 404
            assert (await client.get("/api/v1/health?probe=2")).status_code == 200
        access_events = []
        for item in (await redis_store.xrange(stream_worker.RAW_EVENT_STREAM)):
            envelope = json.loads(item[1]["payload"])
            if envelope.get("transport") == "http_access":
                access_events.append(json.loads(envelope["raw"]))
        assert any(item["http"]["path"] == "/api/v1/missing?probe=1" and item["http"]["status_code"] == 404 and item["http"].get("user_agent") for item in access_events)
        assert any(item["http"]["path"] == "/api/v1/health?probe=2" and item["http"]["status_code"] == 200 for item in access_events)
    finally:
        if prior_redis is None:
            service_app.state._state.pop("redis", None)
        else:
            service_app.state.redis = prior_redis


def test_rate_limit_env_name_precedence_and_legacy_alias(monkeypatch):
    monkeypatch.setenv("INGEST_RATE_LIMIT_PER_MIN", "7")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "9")
    assert security._rate_limit_per_minute() == 7
    monkeypatch.delenv("INGEST_RATE_LIMIT_PER_MIN")
    assert security._rate_limit_per_minute() == 9
    monkeypatch.delenv("RATE_LIMIT_PER_MINUTE")
    assert security._rate_limit_per_minute() == 120


@pytest.mark.asyncio
async def test_ingestion_auth_rate_limit_and_admin_reload_endpoint(redis_store, monkeypatch, tmp_path):
    suffix = uuid.uuid4().hex[:10]
    token = await create_api_key_record(f"rate-test-{suffix}", "rate test agent", is_admin=False)
    admin_token = await create_api_key_record(f"admin-test-{suffix}", "admin test agent", is_admin=True)
    monkeypatch.setattr(security, "RATE_LIMIT_PER_MINUTE", 1)
    service_app.state.redis = redis_store
    rules_file = tmp_path / "live.yml"
    rules_file.write_text(_rule_yaml(5), encoding="utf-8")
    registry = RuleRegistry(tmp_path)
    await registry.load_initial()
    prior_state = {name: getattr(service_app.state, name, None) for name in ("redis", "rule_registry", "correlator", "rules")}
    service_app.state.rule_registry = registry
    service_app.state.correlator = Correlator(redis_store, registry.engine_rules)
    service_app.state.redis = redis_store
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service_app), base_url="http://test") as client:
            assert (await client.post("/api/v1/ingest", json={"event": {"category": "authentication", "outcome": "failure"}})).status_code == 401
            assert (await client.post("/api/v1/admin/rules/reload", headers={"X-API-Key": token})).status_code == 403
            headers = {"Authorization": f"Bearer {token}"}
            accepted = await client.post("/api/v1/ingest", headers=headers, json=auth_event("203.0.113.41", "rate-user"))
            assert accepted.status_code == 202
            assert accepted.json()["stream_id"]
            # The 401, 403, accepted ingest, and its access-telemetry event all enter the raw stream.
            entries = await redis_store.xrange(stream_worker.RAW_EVENT_STREAM)
            assert len(entries) == 4
            payloads = [json.loads(item[1]["payload"]) for item in entries]
            access_events = [json.loads(item["raw"]) for item in payloads if item.get("transport") == "http_access"]
            assert any(item["http"]["path"] == "/api/v1/ingest" and item["http"]["status_code"] == 401 for item in access_events)
            assert any(item["http"]["path"] == "/api/v1/admin/rules/reload" and item["http"]["status_code"] == 403 for item in access_events)
            assert any(item["http"]["path"] == "/api/v1/ingest" and item["http"]["status_code"] == 202 for item in access_events)
            limited = await client.post("/api/v1/ingest", headers=headers, json=auth_event("203.0.113.41", "rate-user"))
            assert limited.status_code == 429
            assert "Retry-After" in limited.headers

            rules_file.write_text(_rule_yaml(2), encoding="utf-8")
            response = await client.post("/api/v1/admin/rules/reload", headers={"X-API-Key": admin_token})
            assert response.status_code == 200
            assert response.json()["updated"] == ["reload-test"]
    finally:
        for name, value in prior_state.items():
            if value is None:
                service_app.state._state.pop(name, None)
            else:
                setattr(service_app.state, name, value)
        async with SessionLocal() as session:
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.key_hash.in_([hash_api_key(token), hash_api_key(admin_token)])))
            await session.commit()


@pytest.mark.asyncio
async def test_normalized_event_is_persisted_and_linked_to_alert():
    event_id = str(uuid.uuid4())
    event = SecurityEvent(event_id=event_id, timestamp=datetime.now(timezone.utc), host={"name": "audit-host"}, source={"ip": "203.0.113.155"}, user={"name": "audit-user"}, **{"event.category": "authentication", "event.outcome": "failure"}, raw_log="audit fixture")
    alert = Alert(rule_id="8601", rule_number=8601, detected_tool="vssadmin", rule_name="Audit linkage test", severity=9, matched_events=[event_id], source_ip=event.source.ip, host_name=event.host.name, user_name=event.user.name)
    try:
        await persist_events([event])
        await save_alert(alert)
        linked = await events_for_alert(alert.alert_id)
        assert [item.event_id for item in linked] == [event_id]
        stored = next(item for item in await list_alerts(rule_id="8601") if item.alert_id == alert.alert_id)
        assert stored.rule_number == 8601 and stored.detected_tool == "vssadmin"
        assert '"detected_tool":"vssadmin"' in stored.model_dump_json()
    finally:
        await remove_event_ids([event_id])


@pytest.mark.asyncio
async def test_bootstrap_key_is_hashed_and_admin_scoped():
    token = "bootstrap-test-" + uuid.uuid4().hex
    await ensure_bootstrap_key(token)
    key_record = await get_api_key(token)
    assert key_record is not None
    assert key_record.is_admin
    assert key_record.key_hash == hash_api_key(token)
    async with SessionLocal() as session:
        await session.execute(delete(ApiKeyRow).where(ApiKeyRow.key_hash == hash_api_key(token)))
        await session.commit()
