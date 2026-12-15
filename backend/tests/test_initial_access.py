from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis

from app.engine.correlator import Correlator, load_rules
from app.engine.registry import RuleRegistry
from app.normalizer.decoders import decode_event

RULES_DIR = Path("/app/rules") if Path("/app/rules").is_dir() else Path(__file__).resolve().parents[2] / "rules"


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/14", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def event(category: str, **fields):
    fields["event.category"] = category
    fields.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return decode_event(fields)


@pytest.mark.asyncio
async def test_initial_access_rules_validate_and_reload():
    registry = RuleRegistry(RULES_DIR)
    await registry.load_initial()
    assert {str(rule.rule_id) for rule in registry.snapshot} >= {"4001", "4002", "4003", "4004", "4005"}
    result = await registry.reload()
    assert result["rejected"] == [] and registry.last_error is None


def test_normalizer_preserves_full_uri_body_and_file_fields():
    web = decode_event({"event.category": "web", "request": {"method": "POST", "path": "/api?q=%2e%2e%2f", "body": "sample"}})
    assert web.http.path == "/api?q=%2e%2e%2f" and web.http.request_body == "sample"
    file_event = decode_event({"event.category": "file", "file": {"path": r"C:\\inetpub\\wwwroot\\drop.aspx"}, "process": {"name": "w3wp.exe"}, "user": {"name": "SYSTEM"}})
    assert file_event.file.name == "drop.aspx" and file_event.file.extension == ".aspx"
    access = decode_event('203.0.113.8 - - [10/Oct/2000:13:55:36 -0700] "GET /find?q=%27+OR+%271%27%3D%271 HTTP/1.1" 200 10 "-" "curl/8"')
    assert access.http.path == "/find?q=%27+OR+%271%27%3D%271"
    assert access.source.ip == "203.0.113.8"


@pytest.mark.asyncio
async def test_web_attack_rules_and_webshell(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    cases = [
        ("4001", "web", {"http.path": "/?q=UNION SELECT 1"}),
        ("4001", "web", {"http.path": "/?q=pg_sleep(5)"}),
        ("4001", "web", {"http.path": "/?q=' OR '1'='1"}),
        ("4002", "web", {"http.path": "/../../../../etc/passwd"}),
        ("4002", "web", {"http.path": "/%2e%2e%2fetc/passwd"}),
        ("4003", "web", {"http.path": "/?x=;id;"}),
        ("4003", "web", {"http.path": "/?x=$(whoami)"}),
        ("4003", "web", {"http.path": "/?x=<script>alert(1)</script>"}),
        ("4001", "web", {"http.path": "/?q=%27+OR+%271%27%3D%271"}),
        ("4002", "web", {"http.path": "/%252e%252e%252fetc/passwd"}),
        ("4003", "web", {"http.path": "/?x=%3cscript%3ealert(1)%3c/script%3e"}),
    ]
    for index, (rule_id, category, fields) in enumerate(cases):
        fields["source.ip"] = f"198.51.100.{index + 1}"
        assert any(a.rule_id == rule_id for a in await engine.evaluate(event(category, **fields)))
    sql_ok = await engine.evaluate(event("web", **{"source.ip": "198.51.100.19", "http.path": "/?q=union select 1", "http.status_code": 200}))
    assert any(a.rule_id == "4001" and a.severity == 15 for a in sql_ok)
    for idx, suffix in enumerate((".php", ".jsp"), 20):
        alerts = await engine.evaluate(event("file", **{"file.path": f"/var/www/html/drop{suffix}", "file.name": f"drop{suffix}", "source.ip": f"198.51.100.{idx}"}))
        assert any(a.rule_id == "4004" and a.severity == 15 for a in alerts)
    windows = await engine.evaluate(event("file", **{"file.path": r"C:\inetpub\wwwroot\drop.aspx", "file.name": "drop.aspx", "source.ip": "198.51.100.25"}))
    assert any(a.rule_id == "4004" and a.severity == 15 for a in windows)


@pytest.mark.asyncio
async def test_root_login_and_success_after_three_failures(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    direct = await engine.evaluate(event("authentication", **{"user.name": "root", "source.ip": "203.0.113.1", "event.outcome": "success"}))
    assert any(a.rule_id == "4005" for a in direct)
    ip = "203.0.113.2"
    for _ in range(3):
        await engine.evaluate(event("authentication", **{"user.name": "sam", "source.ip": ip, "event.outcome": "failure"}))
    success = await engine.evaluate(event("authentication", **{"user.name": "sam", "source.ip": ip, "event.outcome": "success"}))
    assert any(a.rule_id == "4005" for a in success)


@pytest.mark.asyncio
async def test_initial_access_correlates_with_reconnaissance(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    ip = "198.51.100.90"
    for index in range(25):
        await engine.evaluate(event("web", **{"source.ip": ip, "http.status_code": 404, "http.path": f"/missing-{index}"}))
    alerts = await engine.evaluate(event("web", **{"source.ip": ip, "http.path": "/?q=UNION SELECT 1"}))
    assert any(a.rule_id == "4001" for a in alerts)
    assert any(a.rule_id == "9001" and a.severity == 15 for a in alerts)
