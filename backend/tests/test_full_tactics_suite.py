from __future__ import annotations

import os
from datetime import datetime, timezone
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
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/12", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def event(category: str, **fields):
    fields["event.category"] = category
    fields.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return decode_event(fields)


def detector(redis_store):
    return Correlator(redis_store, load_rules(RULES_DIR))


def test_complete_tactic_rule_metadata_and_unique_identifiers():
    rules = RuleRegistry(RULES_DIR)._read_files()
    by_number = {rule.rule_id: rule for rule in rules}
    assert {"1005", "1006", "1007", "1008", "2001", "2002", "2003", "2004", "2007", "2008", "5004", "5005", "5006", "9001"} <= by_number.keys()
    uuids = [rule.id for rule in rules]
    assert len(uuids) == len(set(uuids))
    for rule in rules:
        assert rule.references and rule.logsource and rule.falsepositives
        assert rule.mitre_tactic_id in {"TA0043", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006", "TA0007", "TA0008", "TA0009", "TA0010", "TA0011", "TA0040"}
        assert any(tag.startswith("attack.") for tag in rule.tags)


def test_decoders_cover_nested_dns_proxy_and_windows_fields():
    dns = decode_event({"source": {"ip": "198.51.100.1"}, "dns": {"question": {"name": "example.test", "type": "AXFR"}, "response_code": "REFUSED"}})
    assert dns.event_category == "dns" and dns.field_value("dns.question.type") == "AXFR"
    access = decode_event({"client": {"ip": "198.51.100.2"}, "request": {"method": "GET", "path": "/private", "query_string": "x=1"}, "response": {"status_code": 404}, "user_agent": "scanner"})
    assert access.http.path == "/private?x=1" and access.http.user_agent == "scanner"
    win = decode_event({"EventID": "4769", "TicketEncryptionType": "0x17", "ServiceName": "HTTP/app"})
    assert win.winlog.ticket_encryption_type == "0x17" and win.winlog.service_name == "HTTP/app"


@pytest.mark.asyncio
async def test_stateless_credential_recon_and_directory_rules(redis_store):
    engine = detector(redis_store)
    events = [
        event("process", **{"process.command_line": "cat /etc/shadow"}),
        event("process", **{"process.target_image": r"C:\Windows\System32\lsass.exe", "process.granted_access": "0x1410"}),
        event("process", **{"process.command_line": "cat ~/.bash_history"}),
        event("network", **{"event.outcome": "blocked", "network.tcp_flags": "XMAS"}),
        event("process", **{"process.command_line": "SharpHound.exe -c All"}),
    ]
    expected = ("3003", "1006", "3005", "2002", "5001")
    for item, rule_id in zip(events, expected):
        assert any(alert.rule_id == rule_id for alert in await engine.evaluate(item)), rule_id


@pytest.mark.asyncio
async def test_stateful_network_web_dns_kerberos_and_discovery_rules(redis_store):
    engine = detector(redis_store)
    fired = []
    for index in range(15):
        fired.extend(await engine.evaluate(event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.20", "destination.ip": f"192.0.2.{index % 6}", "destination.port": 1000 + index % 12})))
    assert any(alert.rule_id == "2001" for alert in fired)

    fired = []
    for index in range(25):
        fired.extend(await engine.evaluate(event("web", **{"source.ip": "198.51.100.21", "http.status_code": 404, "http.path": f"/path-{index}"})))
    assert any(alert.rule_id == "2003" for alert in fired)

    fired = []
    for path in ("/.env", "/.git/config", "/swagger.json"):
        fired.extend(await engine.evaluate(event("web", **{"source.ip": "198.51.100.22", "http.status_code": 404, "http.path": path})))
    assert any(alert.rule_id == "2004" for alert in fired)

    fired = []
    for index in range(20):
        fired.extend(await engine.evaluate(event("dns", **{"source.ip": "198.51.100.23", "dns.question.name": f"host-{index}.example.test", "dns.response_code": "NXDOMAIN"})))
    assert any(alert.rule_id == "2008" for alert in fired)

    fired = []
    for _ in range(3):
        fired.extend(await engine.evaluate(event("authentication", **{"event.code": "4769", "source.ip": "198.51.100.24", "user.name": "svc", "winlog.ticket_encryption_type": "0x17", "winlog.service_name": "MSSQLSvc/sql.test"})))
    assert any(alert.rule_id == "1008" for alert in fired)

    fired = []
    for command in ("whoami", "uname -a", "ip addr", "ss -tulpn"):
        fired.extend(await engine.evaluate(event("process", **{"source.ip": "198.51.100.25", "host.name": "ws-1", "host.os": "windows", "user.name": "analyst", "process.command_line": command})))
    assert any(alert.rule_id == "5004" for alert in fired)


@pytest.mark.asyncio
async def test_cross_tactic_alert_contains_correlated_rule_ids_and_techniques(redis_store):
    engine = detector(redis_store)
    fired = []
    for index in range(15):
        fired.extend(await engine.evaluate(event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.30", "destination.ip": f"192.0.2.{index % 6}", "destination.port": 2000 + index})))
    for _ in range(5):
        fired.extend(await engine.evaluate(event("authentication", **{"source.ip": "198.51.100.30", "host.name": "target", "user.name": "admin", "event.outcome": "failure"})))
    for command in ("whoami", "uname", "ip addr", "ss -tulpn"):
        fired.extend(await engine.evaluate(event("process", **{"source.ip": "198.51.100.30", "host.name": "target", "user.name": "admin", "process.command_line": command})))
    alerts = [alert for alert in fired if alert.rule_id == "9001"]
    assert alerts and alerts[-1].severity == 15
    assert {"2001", "1001"} <= set(alerts[-1].correlated_rule_ids)
    assert alerts[-1].mitre_techniques
