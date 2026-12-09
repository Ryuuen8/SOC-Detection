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

RULES_DIR = Path("/app/rules") if Path("/app/rules").is_dir() else Path(__file__).resolve().parents[2] / "rules"


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/13", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest.mark.asyncio
async def test_linux_vector_payload_ingestion_and_rule_firing(redis_store):
    previous = getattr(app.state, "redis", None)
    app.state.redis = redis_store
    app.dependency_overrides[enforce_ingest_rate_limit] = lambda: ApiKeyPrincipal("linux-test", "linux", False, "hash")
    payloads = [
        {"host": {"name": "kali-lab", "os": "linux"}, "source_type": "auditd", "raw_log": 'type=EXECVE msg=audit(1.0:1): argc=5 a0="ldapsearch" a1="-x" a2="-H" a3="ldap://127.0.0.1" a4="dc=example,dc=test"'},
        {"host": {"name": "kali-lab", "os": "linux"}, "source_type": "auditd", "raw_log": 'type=EXECVE msg=audit(1.0:2): argc=2 a0="cat" a1="/etc/shadow"'},
        {"host": {"name": "kali-lab", "os": "linux"}, "source_type": "ufw", "raw_log": 'Dec 1 host kernel: [UFW BLOCK XMAS] IN=eth0 SRC=198.51.100.44 DST=192.0.2.10 PROTO=TCP SPT=44000 DPT=80 FLAGS=FIN,PSH,URG'},
        {"host": {"name": "kali-lab", "os": "linux"}, "source_type": "web", "raw_log": '198.51.100.45 - - [01/Dec/2026:10:00:00 -0800] "GET /search?q=UNION%20SELECT%20password HTTP/1.1" 200 123 "-" "lab-scanner/1.0"'},
    ]
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/api/v1/ingest", json=payloads)
        assert response.status_code == 202 and response.json()["count"] == 4

        records = await redis_store.xrange("stream:raw_events")
        decoded = []
        for _, fields in records:
            envelope = json.loads(fields["payload"])
            original = json.loads(envelope["raw"])
            if original.get("source_type"):
                decoded.append(decode_event(original))
        assert len(decoded) == 4
        assert decoded[0].process.command_line == "ldapsearch -x -H ldap://127.0.0.1 dc=example,dc=test"
        assert decoded[1].process.name == "cat" and "/etc/shadow" in decoded[1].process.command_line
        assert decoded[2].network.tcp_flags == "XMAS"
        assert decoded[3].http.path == "/search?q=UNION%20SELECT%20password"

        engine = Correlator(redis_store, load_rules(RULES_DIR))
        alerts = [alert for event in decoded for alert in await engine.evaluate(event)]
        fired = {alert.rule_id for alert in alerts}
        assert {"5001", "1005", "2002", "4001"} <= fired
    finally:
        app.dependency_overrides.pop(enforce_ingest_rate_limit, None)
        if previous is None:
            app.state._state.pop("redis", None)
        else:
            app.state.redis = previous


def test_linux_vector_raw_log_formats_decode():
    ssh = decode_event({"source_type": "sshd", "raw_log": "Dec 1 node sshd[123]: Failed password for root from 203.0.113.12 port 22 ssh2"})
    assert ssh.event_category == "authentication" and ssh.source.ip == "203.0.113.12"
    access = decode_event({"source_type": "web", "raw_log": '203.0.113.8 - - [01/Dec/2026] "GET /x?q=1 HTTP/1.1" 404 10 "-" "curl/8"'})
    assert access.event_category == "web" and access.http.path == "/x?q=1" and access.http.user_agent == "curl/8"
    dns = decode_event({"source_type": "dns", "raw_log": "Dec 1 dnsmasq[12]: query[A] example.test from 203.0.113.9"})
    assert dns.event_category == "dns" and dns.dns.query_name == "example.test"
