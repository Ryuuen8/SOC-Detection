import os
from pathlib import Path
from datetime import datetime, timezone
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


def make_event(redis_event_category="process", **fields):
    fields["event.category"] = redis_event_category
    fields.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return decode_event(fields)


@pytest.mark.asyncio
async def test_lateral_rules_validate_and_hot_reload():
    registry = RuleRegistry(RULES_DIR)
    await registry.load_initial()
    assert {rule.rule_id for rule in registry.snapshot} >= {"8201", "8202", "8203", "8204", "8205"}
    result = await registry.reload()
    assert not result["rejected"]
    assert registry.last_error is None


@pytest.mark.asyncio
async def test_lateral_movement_signatures(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    cases = [
        ("8201", make_event(process={"name": "ssh", "command_line": "ssh -i /tmp/stolen_key -o StrictHostKeyChecking=no root@10.10.10.5"}), 11),
        ("8201", make_event(process={"name": "ssh", "command_line": "ssh -D 1080 pivot@10.10.10.5"}), 11),
        ("8202", make_event(process={"name": "net.exe", "command_line": r"net use \\10.10.10.5\ADMIN$"}), 11),
        ("8202", decode_event({"EventID": "5140", "IpAddress": "10.10.10.7", "SubjectUserName": "admin", "ShareName": r"\\*\C$"}), 11),
        ("8203", make_event(process={"name": "psexec.exe", "command_line": r"psexec.exe \\10.10.10.5 cmd.exe"}), 15),
        ("8203", make_event(process={"name": "python", "command_line": "wmiexec.py corp/admin@10.10.10.5"}), 15),
        ("8203", make_event(process={"name": "netexec", "command_line": "netexec smb 10.10.10.0/24"}), 15),
        ("8204", make_event(process={"name": "wmic.exe", "command_line": 'wmic /node:10.10.10.5 process call create "cmd.exe"'}), 11),
        ("8204", make_event(process={"name": "powershell.exe", "command_line": "Invoke-Command -ComputerName DC01 -ScriptBlock { whoami }"}), 11),
        ("8205", make_event(process={"name": "xfreerdp", "command_line": "xfreerdp /v:10.10.10.5 /u:Administrator /pth:aad3b435..."}), 11),
    ]
    for rule_id, item, severity in cases:
        fired = await engine.evaluate(item)
        match = next((alert for alert in fired if alert.rule_id == rule_id), None)
        assert match is not None, rule_id
        assert match.severity == severity


@pytest.mark.asyncio
async def test_ntlm_type_three_logon_and_smb_5145_normalization(redis_store):
    logon = decode_event({"EventID": "4624", "IpAddress": "10.10.10.8", "TargetUserName": "Administrator", "LogonType": "3", "AuthenticationPackageName": "NTLM"})
    assert logon.event_code == "4624" and logon.event_outcome == "success"
    assert logon.source.ip == "10.10.10.8" and logon.user.name == "Administrator"
    assert logon.logon_type == "3"
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    assert any(alert.rule_id == "8205" and alert.severity == 11 for alert in await engine.evaluate(logon))

    share = decode_event({"EventID": "5145", "IpAddress": "10.10.10.8", "SubjectUserName": "Administrator", "ShareName": r"\\*\ADMIN$", "RelativeTargetName": "test.txt"})
    assert share.event_code == "5145" and share.source.ip == "10.10.10.8"
    assert share.user.name == "Administrator" and share.file.path == "test.txt"


@pytest.mark.asyncio
async def test_cross_tactic_credential_then_ssh_on_same_host(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    first = make_event("process", host={"name": "pivot-1"}, process={"name": "cat", "command_line": "cat /etc/shadow"})
    second = make_event("process", host={"name": "pivot-1"}, process={"name": "ssh", "command_line": "ssh -D 1080 pivot@10.10.10.5"})
    first_alerts = await engine.evaluate(first)
    assert any(alert.rule_id == "3003" for alert in first_alerts)
    alerts = await engine.evaluate(second)
    assert any(alert.rule_id == "8201" for alert in alerts)
    chain = next(alert for alert in alerts if alert.rule_id == "9001")
    assert chain.severity == 15
    assert {"3003", "8201"} <= set(chain.correlated_rule_ids)
