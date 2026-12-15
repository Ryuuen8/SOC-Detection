from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as redis

from app.api.main import app
from app.core.security import ApiKeyPrincipal, enforce_ingest_rate_limit
from app.engine.correlator import Correlator, load_rules
from app.normalizer.decoders import decode_event
from app.workers.stream_worker import RAW_EVENT_STREAM

RULES_DIR = Path("/app/rules") if Path("/app/rules").is_dir() else Path(__file__).resolve().parents[2] / "rules"


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/12", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def vector_event(code: int, channel: str, event_data: dict, **extra):
    return {"event_id": code, "channel": channel, "computer": "WIN-DC01", "timestamp": "2026-11-27T12:00:00Z", "event_data": event_data, **extra}


@pytest.mark.asyncio
async def test_vector_single_and_json_array_ingest(redis_store):
    previous_redis = getattr(app.state, "redis", None)
    app.state.redis = redis_store
    app.dependency_overrides[enforce_ingest_rate_limit] = lambda: ApiKeyPrincipal("agent-test", "windows", False, "hash")
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            single = await client.post("/api/v1/ingest", content=json.dumps(vector_event(4625, "Security", {"TargetUserName": "alice", "IpAddress": "203.0.113.8"})), headers={"Content-Type": "application/json"})
            assert single.status_code == 202 and single.json()["stream_id"]
            batch = await client.post("/api/v1/ingest", json=[vector_event(4625, "Security", {"TargetUserName": "bob"}), vector_event(1, "Microsoft-Windows-Sysmon/Operational", {"Image": "C:\\Windows\\System32\\cmd.exe"})], headers={"Content-Type": "application/json"})
            assert batch.status_code == 202
            assert batch.json()["count"] == 2 and len(batch.json()["stream_ids"]) == 2
            # Each request also generates one HTTP access telemetry record.
            assert await redis_store.xlen(RAW_EVENT_STREAM) == 5
    finally:
        app.dependency_overrides.pop(enforce_ingest_rate_limit, None)
        if previous_redis is None:
            app.state._state.pop("redis", None)
        else:
            app.state.redis = previous_redis


@pytest.mark.asyncio
async def test_windows_vector_events_fire_existing_rules(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    fired = []
    for index in range(5):
        item = decode_event(vector_event(4625, "Security", {"TargetUserName": "alice", "SubjectUserName": "SYSTEM", "IpAddress": "::ffff:203.0.113.15", "LogonType": "10"}))
        assert item.host.name == "WIN-DC01" and item.source.ip == "203.0.113.15" and item.user.name == "alice"
        fired.extend(await engine.evaluate(item))
    assert any(alert.rule_id == "1001" for alert in fired)

    lsass = decode_event(vector_event(10, "Microsoft-Windows-Sysmon/Operational", {"SourceImage": "C:\\Tools\\reader.exe", "TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1010", "User": "analyst"}))
    assert lsass.process.target_image.endswith("lsass.exe") and lsass.process.granted_access == "0x1010"
    assert lsass.process.name == "reader.exe"
    alerts = await engine.evaluate(lsass)
    assert any(alert.rule_id == "3001" for alert in alerts)

    kerberoast = []
    for _ in range(3):
        item = decode_event(vector_event(4769, "Security", {"TargetUserName": "svc_sql", "IpAddress": "203.0.113.20", "TicketEncryptionType": "0x17", "ServiceName": "MSSQLSvc/sql01"}))
        assert item.winlog.ticket_encryption_type == "0x17"
        kerberoast.extend(await engine.evaluate(item))
    assert any(alert.rule_id == "1008" for alert in kerberoast)

    bloodhound = decode_event(vector_event(1, "Microsoft-Windows-Sysmon/Operational", {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -c Invoke-BloodHound", "ParentImage": "C:\\Windows\\explorer.exe"}))
    assert "Invoke-BloodHound" in bloodhound.process.command_line
    assert any(alert.rule_id == "5001" for alert in await engine.evaluate(bloodhound))

    webshell = decode_event(vector_event(11, "Microsoft-Windows-Sysmon/Operational", {"TargetFilename": "C:\\inetpub\\wwwroot\\shell.aspx", "Image": "C:\\Windows\\System32\\w3wp.exe"}))
    assert webshell.file.name == "shell.aspx" and webshell.event_category == "file"
    assert any(alert.rule_id == "4004" for alert in await engine.evaluate(webshell))


def test_pre_normalized_vector_and_raw_windows_event_shapes():
    normalized = {
        "host": {"name": "WIN-01", "os": "windows"},
        "event": {"code": "4769", "category": "authentication", "outcome": "success"},
        "winlog": {"channel": "Security", "ticket_encryption_type": "0x17", "service_name": "HTTP/app"},
        "user": {"name": "svc"}, "source": {"ip": "203.0.113.2"}, "raw_log": "{\"record\":1}",
    }
    event = decode_event(normalized)
    assert event.event_code == "4769" and event.winlog.ticket_encryption_type == "0x17"
    assert event.host.os == "windows" and event.user.name == "svc"

