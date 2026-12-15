import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis

from app.engine.correlator import Correlator, TRACKED_KILL_CHAIN_TACTICS, load_rules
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


def event(category="process", **fields):
    fields["event.category"] = category
    fields.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return decode_event(fields)


@pytest.mark.asyncio
async def test_collection_rules_validate_and_hot_reload():
    registry = RuleRegistry(RULES_DIR)
    await registry.load_initial()
    rules = {rule.rule_id: rule for rule in registry.snapshot}
    assert {"8301", "8302", "8303", "8304"} <= rules.keys()
    assert all(rules[rule_id].mitre_tactic_id == "TA0009" for rule_id in ("8301", "8302", "8303", "8304"))
    assert TRACKED_KILL_CHAIN_TACTICS.index("collection") == TRACKED_KILL_CHAIN_TACTICS.index("lateral_movement") + 1
    result = await registry.reload()
    assert not result["rejected"]
    assert registry.last_error is None


@pytest.mark.asyncio
async def test_collection_process_detection_examples(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    cases = [
        ("8301", event(process={"name": "tar", "command_line": "tar -czf /tmp/exfil_data.tar.gz /etc /var/www/html"}), 11),
        ("8301", event(process={"name": "powershell.exe", "command_line": r"Compress-Archive -Path C:\Users\Admin\Documents -DestinationPath C:\Users\Public\docs.zip"}), 11),
        ("8302", event(process={"name": "mysqldump", "command_line": "mysqldump -u root --all-databases > /tmp/db.sql"}), 11),
        ("8302", event(process={"name": "pg_dump", "command_line": "pg_dump -U postgres prod_db -f /dev/shm/dump.sql"}), 11),
        ("8303", event(process={"name": "find", "command_line": 'find / -name "*.kdbx" -o -name "*.pem" 2>/dev/null'}), 7),
        ("8303", event(process={"name": "findstr.exe", "command_line": "findstr /si password *.txt *.xml *.ini"}), 7),
    ]
    for rule_id, item, severity in cases:
        alerts = await engine.evaluate(item)
        alert = next((alert for alert in alerts if alert.rule_id == rule_id), None)
        assert alert is not None, rule_id
        assert alert.severity == severity


@pytest.mark.asyncio
async def test_archive_and_database_staging_file_events(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    for path, name in (
        ("/dev/shm/staged_secrets.tar.gz", "staged_secrets.tar.gz"),
        (r"C:\Users\Public\backup.7z", "backup.7z"),
    ):
        item = event("file", **{"file.path": path, "file.name": name})
        alerts = await engine.evaluate(item)
        alert = next((alert for alert in alerts if alert.rule_id == "8304"), None)
        assert alert is not None
        assert alert.severity == 7

    sysmon = decode_event({"EventID": "11", "host": {"os": "windows", "name": "ws-1"}, "TargetFilename": r"C:\Users\Public\backup.7z"})
    assert sysmon.event_category == "file" and sysmon.event_code == "11"
    assert sysmon.file.path == r"C:\Users\Public\backup.7z"
    assert sysmon.file.name == "backup.7z"
    assert any(alert.rule_id == "8304" for alert in await engine.evaluate(sysmon))


@pytest.mark.asyncio
async def test_lateral_movement_then_collection_triggers_kill_chain(redis_store):
    engine = Correlator(redis_store, load_rules(RULES_DIR))
    pivot = event(host={"name": "collection-pivot"}, process={"name": "ssh", "command_line": "ssh -D 1080 pivot@10.10.10.5"})
    archive = event(host={"name": "collection-pivot"}, process={"name": "tar", "command_line": "tar -czf /tmp/exfil_data.tar.gz /etc /var/www/html"})
    assert any(alert.rule_id == "8201" for alert in await engine.evaluate(pivot))
    alerts = await engine.evaluate(archive)
    assert any(alert.rule_id == "8301" for alert in alerts)
    chain = next(alert for alert in alerts if alert.rule_id == "9001")
    assert chain.severity == 15
    assert {"8201", "8301"} <= set(chain.correlated_rule_ids)
