from __future__ import annotations

import asyncio
import os
import shutil
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis

from app.engine.correlator import Correlator
from app.engine.registry import RuleRegistry
from app.normalizer.decoders import decode_event

RULES_DIR = Path("/app/rules") if Path("/app/rules").is_dir() else Path(__file__).resolve().parents[2] / "rules"
DEFENSE_RULES = RULES_DIR / "defense_evasion.yml"


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/13", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def event(category: str = "process", **fields):
    fields["event.category"] = category
    fields.setdefault("host.name", "defense-evasion-host")
    return decode_event(fields)


def test_defense_evasion_rules_validate_and_hot_reload(tmp_path):
    shutil.copyfile(DEFENSE_RULES, tmp_path / DEFENSE_RULES.name)
    registry = RuleRegistry(tmp_path)
    initial = registry._read_files()
    by_id = {rule.rule_id: rule for rule in initial}
    assert set(by_id) == {str(number) for number in range(8101, 8107)}
    for rule in initial:
        assert rule.rule_number == int(rule.rule_id)
        assert rule.status == "stable" and rule.mitre_tactic_id == "TA0005"
        assert rule.level and rule.references and rule.detection and rule.falsepositives
        assert rule.threshold == 1

    asyncio.run(registry.load_initial())
    rule_path = tmp_path / DEFENSE_RULES.name
    rule_path.write_text(rule_path.read_text().replace("  cooldown: 60", "  cooldown: 61", 1))
    result = asyncio.run(registry.reload())
    assert result["updated"] == ["8101"] and result["rejected"] == []
    assert next(rule for rule in registry.snapshot if rule.rule_id == "8101").cooldown == 61


def test_windows_event_log_clear_normalization():
    security = decode_event({"EventID": "1102", "SubjectUserName": "admin", "Computer": "win01"})
    assert security.event_code == "1102" and security.event_category == "process"
    assert security.event_action == "security_log_cleared" and security.user.name == "admin"
    system = decode_event({"EventID": "104", "SubjectUserName": "admin", "Computer": "win01"})
    assert system.event_code == "104" and system.event_category == "system"
    assert system.event_action == "system_log_cleared" and system.user.name == "admin"


@pytest.mark.asyncio
async def test_defense_evasion_rules_fire(redis_store):
    rules = [rule.model_dump() for rule in RuleRegistry(RULES_DIR)._read_files()]
    engine = Correlator(redis_store, rules)
    cases = [
        ("8101", event(**{"process.name": "rm", "process.command_line": "rm -f /var/log/auth.log"}), 15),
        ("8101", event(**{"process.name": "wevtutil.exe", "process.command_line": "wevtutil.exe cl Security", "host.os": "windows"}), 15),
        ("8101", decode_event({"EventID": "1102", "SubjectUserName": "admin", "Computer": "clear-host"}), 15),
        ("8102", event(**{"process.command_line": "history -c"}), 11),
        ("8102", event(**{"process.command_line": "unset HISTFILE"}), 11),
        ("8102", event(**{"process.command_line": "ln -sf /dev/null ~/.bash_history"}), 11),
        ("8103", event(**{"process.command_line": "ufw disable"}), 15),
        ("8103", event(**{"process.command_line": "systemctl stop auditd"}), 15),
        ("8103", event(**{"process.command_line": "auditctl -e 0"}), 15),
        ("8103", event(**{"process.command_line": "Set-MpPreference -DisableRealtimeMonitoring $true", "host.os": "windows"}), 15),
        ("8104", event(**{"process.name": "touch", "process.command_line": "touch -r /bin/ls /tmp/backdoor"}), 7),
        ("8105", event(**{"process.name": r"C:\Users\Public\svchost.exe", "host.os": "windows"}), 11),
        ("8105", event(**{"process.name": "/dev/shm/.payload", "process.command_line": "/dev/shm/.payload", "host.os": "linux"}), 11),
        ("8106", event(**{"process.command_line": "[Ref].Assembly.GetType('AmsiUtils').GetField('amsiInitFailed')", "host.os": "windows"}), 11),
        ("8106", event("file", **{"file.path": "/tmp/.hidden_agent"}), 11),
    ]
    for rule_id, observed, severity in cases:
        alerts = await engine.evaluate(observed)
        alert = next((item for item in alerts if item.rule_id == rule_id), None)
        assert alert is not None, f"expected {rule_id}: {observed.model_dump()}"
        assert alert.severity == severity


@pytest.mark.asyncio
async def test_privilege_escalation_plus_defense_evasion_emits_rule_9001(redis_store):
    rules = [rule.model_dump() for rule in RuleRegistry(RULES_DIR)._read_files()]
    engine = Correlator(redis_store, rules)
    privilege = event("file", **{
        "file.path": "/etc/sudoers.d/backdoor",
        "host.name": "defense-chain-host",
        "source.ip": "198.51.100.81",
    })
    defense = decode_event({
        "EventID": "1102",
        "SubjectUserName": "admin",
        "Computer": "defense-chain-host",
        "source.ip": "198.51.100.81",
    })
    assert any(alert.rule_id == "8001" for alert in await engine.evaluate(privilege))
    alerts = await engine.evaluate(defense)
    assert any(alert.rule_id == "8101" for alert in alerts)
    chain = next(alert for alert in alerts if alert.rule_id == "9001")
    assert chain.severity == 15
    assert {"8001", "8101"} <= set(chain.correlated_rule_ids)
