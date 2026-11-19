from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis

from app.engine.correlator import Correlator
from app.normalizer.decoders import decode_event


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/14", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def event(category, **data):
    data["event.category"] = category
    data.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return decode_event(data)


@pytest.mark.asyncio
async def test_firewall_port_scan(redis_store):
    engine = Correlator(redis_store)
    fired = []
    for port in range(20, 32):
        e = event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.40", "destination.ip": "192.0.2.10", "destination.port": port, "network.protocol": "tcp"})
        # Need 15 attempts while retaining 12 distinct destination ports.
        fired.extend(await engine.evaluate(e))
        if port in (22, 24, 26):
            dup = event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.40", "destination.ip": "192.0.2.10", "destination.port": port, "network.protocol": "tcp"})
            fired.extend(await engine.evaluate(dup))
    assert any(alert.rule_id == "2001" for alert in fired)


@pytest.mark.asyncio
async def test_web_enumeration_and_sensitive_paths(redis_store):
    engine = Correlator(redis_store)
    fired = []
    for index in range(26):
        e = event("web", **{"source.ip": "198.51.100.41", "http.method": "GET", "http.path": f"/admin-{index}", "http.status_code": 404})
        fired.extend(await engine.evaluate(e))
    for path in ("/.env", "/.git/config", "/backup.zip"):
        e = event("web", **{"source.ip": "198.51.100.42", "http.method": "GET", "http.path": path, "http.status_code": 404})
        fired.extend(await engine.evaluate(e))
    assert any(alert.rule_id == "2003" for alert in fired)
    assert any(alert.rule_id == "2004" for alert in fired)


@pytest.mark.asyncio
async def test_host_discovery_command_burst(redis_store):
    engine = Correlator(redis_store)
    fired = []
    for command in ("whoami", "id", "cat /etc/passwd", "ss -tulpn"):
        e = event("process", **{"host.name": "web01", "user.name": "www-data", "process.name": command.split()[0], "process.command_line": command})
        fired.extend(await engine.evaluate(e))
    assert any(alert.rule_id == "2005" for alert in fired)


@pytest.mark.asyncio
async def test_recon_then_bruteforce_emits_kill_chain_alert(redis_store):
    engine = Correlator(redis_store)
    fired = []
    scan_ports = list(range(1000, 1012)) + [1000, 1001, 1002]
    for port in scan_ports:
        data = {"event.outcome": "blocked", "source.ip": "198.51.100.43", "destination.ip": "192.0.2.12", "destination.port": port}
        fired.extend(await engine.evaluate(event("network", **data)))
    later = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()
    for user in ("root", "admin", "guest", "oracle", "postgres"):
        e = event("authentication", **{"source.ip": "198.51.100.43", "host.name": "ssh01", "user.name": user, "event.outcome": "failure", "timestamp": later})
        fired.extend(await engine.evaluate(e))
    assert any(alert.rule_id == "2001" for alert in fired)
    assert any(alert.rule_id == "1001" for alert in fired)
    assert any(alert.rule_id == "2006" and alert.severity == 14 for alert in fired)


@pytest.mark.asyncio
async def test_twenty_syn_drops_fire_stealth_scan_rule(redis_store):
    engine = Correlator(redis_store)
    fired = []
    for index in range(20):
        e = event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.44", "destination.ip": "192.0.2.44", "destination.port": 2000 + index, "network.protocol": "tcp", "network.tcp_flags": "SYN"})
        fired.extend(await engine.evaluate(e))
    assert any(alert.rule_id == "2002" for alert in fired)


@pytest.mark.asyncio
async def test_bruteforce_rule_2006_only_fires_after_recon_and_threshold(redis_store):
    engine = Correlator(redis_store)
    for port in list(range(2100, 2112)) + [2100, 2101, 2102]:
        await engine.evaluate(event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.45", "destination.ip": "192.0.2.45", "destination.port": port}))
    seen = []
    for index in range(4):
        seen.extend(await engine.evaluate(event("authentication", **{"source.ip": "198.51.100.45", "host.name": "ssh02", "user.name": f"user{index}", "event.outcome": "failure"})))
    assert not any(alert.rule_id == "2006" for alert in seen)
    seen.extend(await engine.evaluate(event("authentication", **{"source.ip": "198.51.100.45", "host.name": "ssh02", "user.name": "user4", "event.outcome": "failure"})))
    assert any(alert.rule_id == "2006" for alert in seen)


def test_text_decoders_normalize_firewall_access_and_process_logs():
    fw = decode_event("Nov 19 host kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.8 DST=192.0.2.4 PROTO=TCP SPT=50000 DPT=443 SYN")
    assert fw.event_category == "network" and fw.event_outcome == "blocked"
    assert fw.source.ip == "198.51.100.8" and fw.destination.port == 443
    access = decode_event('198.51.100.8 - - [19/Nov/2026] "GET /.env HTTP/1.1" 404 123')
    assert access.event_category == "web" and access.http.path == "/.env"
    process = decode_event("whoami")
    assert process.event_category == "process" and process.process.name == "whoami"


def test_recon_decoders_support_tcp_flag_variants_nested_web_json_and_auditd():
    syn = decode_event("Nov 19 host kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.8 DST=192.0.2.4 PROTO=TCP DPT=443 SYN")
    assert syn.network.protocol == "tcp" and syn.network.tcp_flags == "SYN"
    xmas = decode_event("Nov 19 host kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.8 DST=192.0.2.4 PROTO=TCP DPT=80 FLAGS=FIN,PSH,URG")
    assert xmas.network.tcp_flags == "XMAS"
    web = decode_event({"client": {"ip": "198.51.100.10"}, "request": {"method": "GET", "path": "/.git/config"}, "response": {"status_code": 404}})
    assert web.event_category == "web" and web.source.ip == "198.51.100.10" and web.http.path == "/.git/config"
    audit = decode_event('type=EXECVE msg=audit(1.0:1): argc=3 a0="cat" a1="/etc/passwd" auid=1000 acct="analyst"')
    assert audit.event_category == "process" and audit.user.name == "analyst"
    assert audit.process.name == "cat" and "etc/passwd" in (audit.process.command_line or "")
    audit_packet = decode_event("Nov 19 host kernel: [UFW AUDIT] IN=lo SRC=127.0.0.1 DST=127.0.0.1 PROTO=UDP DPT=514")
    assert audit_packet.event_category == "authentication" and audit_packet.event_outcome == "unknown"
