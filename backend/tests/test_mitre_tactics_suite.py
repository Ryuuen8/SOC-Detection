from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import pytest
import pytest_asyncio
import redis.asyncio as redis
import yaml

from app.engine.correlator import Correlator, load_rules
from app.engine.registry import RuleRegistry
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


def event(category: str, **fields):
    fields["event.category"] = category
    fields.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return decode_event(fields)


def engine(redis_store) -> Correlator:
    return Correlator(redis_store, load_rules(RULES_DIR))


def test_rules_have_sigma_metadata_and_unique_uuid4_ids():
    rules = RuleRegistry(RULES_DIR)._read_files()
    assert len(rules) >= 20
    ids = [rule.id for rule in rules]
    assert len(ids) == len(set(ids))
    for rule in rules:
        assert UUID(rule.id).version == 4
        assert rule.title and rule.status and rule.description
        assert rule.mitre_tactic_id in {"TA0043", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006", "TA0007", "TA0008", "TA0009", "TA0010", "TA0011", "TA0040"}
        assert rule.references and rule.logsource and rule.detection
        assert rule.falsepositives and rule.level
        assert any(tag.startswith("attack.") for tag in rule.tags)
        assert all(tag == tag.lower() for tag in rule.tags)
        assert any("github.com/SigmaHQ/sigma" in ref for ref in rule.references)
        assert any("github.com/wazuh/wazuh-ruleset" in ref for ref in rule.references)
        assert any("attack.mitre.org/techniques/" in ref for ref in rule.references)


@pytest.mark.asyncio
async def test_stateless_sigma_modifiers_and_selection_or(redis_store):
    detection = engine(redis_store)
    cases = [
        ("3001", event("process", **{"event.code": "10", "process.target_name": r"C:\\Windows\\System32\\lsass.exe", "process.access_mask": "0x1410"})),
        ("3002", event("process", **{"process.command_line": r"reg.exe save HKLM\SAM C:\\temp\\sam.save"})),
        ("3003", event("process", **{"process.command_line": "cat /etc/shadow"})),
        ("3004", event("process", **{"process.command_line": "grep API_KEY .env"})),
        ("3005", event("process", **{"process.command_line": "cat ~/.bash_history"})),
        ("3006", event("process", **{"process.command_line": "cp ~/.ssh/id_rsa /tmp/key"})),
        ("3009", event("process", **{"process.command_line": "cat ~/.aws/credentials"})),
        ("3008", event("authentication", **{"event.code": "4768", "labels": {"pre_auth_type": "0"}})),
        ("5001", event("process", **{"process.command_line": "SharpHound.exe -c All"})),
    ]
    for rule_id, item in cases:
        alerts = await detection.evaluate(item)
        assert any(alert.rule_id == rule_id for alert in alerts), rule_id


@pytest.mark.asyncio
async def test_recon_dns_and_web_rule_correlations(redis_store):
    detection = engine(redis_store)
    fired = []
    for index in range(15):
        fired.extend(await detection.evaluate(event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.70", "destination.ip": f"192.0.2.{index % 6 + 1}", "destination.port": 8000 + index % 10})))
    assert any(alert.rule_id == "2001" for alert in fired)
    malformed = await detection.evaluate(event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.71", "network.tcp_flags": "NULL"}))
    assert any(alert.rule_id == "2002" for alert in malformed)
    fired = []
    for index in range(25):
        fired.extend(await detection.evaluate(event("web", **{"source.ip": "198.51.100.72", "http.status_code": 404, "http.path": f"/dir-{index}"})))
    assert any(alert.rule_id == "2003" for alert in fired)
    fired = []
    for path in ("/.env", "/.git/config", "/backup.zip"):
        fired.extend(await detection.evaluate(event("web", **{"source.ip": "198.51.100.73", "http.status_code": 404, "http.path": path})))
    assert any(alert.rule_id == "2004" for alert in fired)
    axfr = await detection.evaluate(event("network", **{"source.ip": "198.51.100.74", "dns.query_name": "example.test", "dns.query_type": "AXFR"}))
    assert any(alert.rule_id == "2007" for alert in axfr)
    fired = []
    for index in range(20):
        fired.extend(await detection.evaluate(event("network", **{"source.ip": "198.51.100.75", "dns.query_name": f"host-{index}.example.test", "dns.response_code": "NXDOMAIN"})))
    assert any(alert.rule_id == "2008" for alert in fired)


@pytest.mark.asyncio
async def test_credential_attack_correlations_and_success_escalation(redis_store):
    detection = engine(redis_store)
    fired = []
    for index in range(5):
        fired.extend(await detection.evaluate(event("authentication", **{"source.ip": "198.51.100.80", "host.name": "ssh-a", "user.name": "root", "event.outcome": "failure"})))
    assert any(alert.rule_id == "1001" for alert in fired)
    spray = []
    for index in range(10):
        spray.extend(await detection.evaluate(event("authentication", **{"source.ip": "198.51.100.81", "host.name": "ssh-b", "user.name": f"user{index % 3}", "event.outcome": "failure"})))
    assert any(alert.rule_id == "1002" for alert in spray)
    distributed = []
    for index in range(15):
        distributed.extend(await detection.evaluate(event("authentication", **{"source.ip": f"198.51.100.{90 + index % 4}", "host.name": "ssh-c", "user.name": "same-account", "event.outcome": "failure"})))
    assert any(alert.rule_id == "1003" for alert in distributed)
    success = await detection.evaluate(event("authentication", **{"source.ip": "198.51.100.80", "host.name": "ssh-a", "user.name": "root", "event.outcome": "success"}))
    assert any(alert.rule_id == "1004" and alert.severity == 15 for alert in success)
    rc4 = []
    for _ in range(3):
        rc4.extend(await detection.evaluate(event("authentication", **{"event.code": "4769", "source.ip": "198.51.100.82", "user.name": "analyst", "labels": {"ticket_encryption_type": "0x17", "service_name": "MSSQLSvc/sql.example.test"}})))
    assert any(alert.rule_id == "1008" for alert in rc4)


@pytest.mark.asyncio
async def test_discovery_burst_smb_decoders_and_cross_tactic_alert(redis_store):
    detection = engine(redis_store)
    fired = []
    for command in ("whoami", "id", "uname -a", "ip addr"):
        fired.extend(await detection.evaluate(event("process", **{"source.ip": "198.51.100.83", "host.name": "workstation", "user.name": "analyst", "process.command_line": command})))
    assert any(alert.rule_id == "2005" for alert in fired)
    shares = []
    for _ in range(5):
        shares.extend(await detection.evaluate(decode_event({"EventID": "5140", "IpAddress": "198.51.100.84", "SubjectUserName": "analyst", "Computer": "fileserver"})))
    assert any(alert.rule_id == "5002" for alert in shares)
    smb = []
    for _ in range(5):
        smb.extend(await detection.evaluate(event("process", **{"source.ip": "198.51.100.85", "process.command_line": "smbclient -L //server"})))
    assert any(alert.rule_id == "5003" for alert in smb)

    # One source first triggers reconnaissance, then a credential access detection.
    for index in range(15):
        await detection.evaluate(event("network", **{"event.outcome": "blocked", "source.ip": "198.51.100.86", "destination.ip": f"192.0.2.{index % 5}", "destination.port": 7000 + index % 10}))
    escalated = await detection.evaluate(event("process", **{"source.ip": "198.51.100.86", "host.name": "target", "process.command_line": "cat /etc/shadow"}))
    assert any(alert.rule_id == "3003" for alert in escalated)
    assert any(alert.rule_id == "9001" and alert.severity == 15 for alert in escalated)


def test_windows_dns_audit_and_access_decoders():
    tgs = decode_event({"EventID": "4769", "IpAddress": "198.51.100.90", "TargetUserName": "svc_user", "TicketEncryptionType": "0x17", "ServiceName": "HTTP/app"})
    assert tgs.event_code == "4769" and tgs.labels["ticket_encryption_type"] == "0x17"
    smb = decode_event({"EventID": "5140", "IpAddress": "198.51.100.91", "SubjectUserName": "analyst"})
    assert smb.event_category == "network" and smb.event_action == "smb_share_access"
    dns = decode_event({"source": {"ip": "198.51.100.92"}, "dns": {"query_name": "example.test", "query_type": "AXFR", "response_code": "NOERROR"}})
    assert dns.dns.query_type == "AXFR" and dns.source.ip == "198.51.100.92"
    xml = decode_event('<Event><System><EventID>4769</EventID><Computer>dc01</Computer></System><EventData><Data Name="IpAddress">198.51.100.93</Data><Data Name="TargetUserName">svc</Data><Data Name="TicketEncryptionType">0x17</Data><Data Name="ServiceName">HTTP/web</Data></EventData></Event>')
    assert xml.event_code == "4769" and xml.labels["ticket_encryption_type"] == "0x17"
    bind = decode_event('Nov 19 dns01 named[42]: client 198.51.100.94#53000: query: example.test IN AXFR +')
    assert bind.dns.query_type == "AXFR" and bind.source.ip == "198.51.100.94"
    coredns = decode_event('[INFO] 198.51.100.95:54321 - 12345 "A IN example.test. udp 41 false 512" NOERROR qr,aa,rd 116 0.001234s')
    assert coredns.event_category == "dns" and coredns.source.ip == "198.51.100.95"
    assert coredns.dns.query_type == "A" and coredns.dns.response_code == "NOERROR"
    audit_file = decode_event('type=PATH msg=audit(1.0:2): item=0 name="/etc/shadow" inode=123 auid=1000 comm="cat" exe="/usr/bin/cat"')
    assert audit_file.event_category == "process" and "/etc/shadow" in audit_file.process.command_line
