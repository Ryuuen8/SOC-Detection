from __future__ import annotations

import os
import json
import runpy
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest
import pytest_asyncio
import redis.asyncio as redis
import yaml

from app.engine.correlator import Correlator, load_rules
from app.alerts.store import _event_row
from app.normalizer.decoders import decode_event

RULES_DIR = Path("/app/rules") if Path("/app/rules").is_dir() else Path(__file__).resolve().parents[2] / "rules"
REPO_LAB_DIR = Path(__file__).resolve().parents[2] / "lab"
LAB_DIR = Path("/lab") if (Path("/lab") / "docker-compose.lab.yml").is_file() else REPO_LAB_DIR


@pytest_asyncio.fixture
async def redis_store():
    configured = os.getenv("TEST_REDIS_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    parts = urlsplit(configured)
    client = redis.from_url(urlunsplit((parts.scheme, parts.netloc, "/10", parts.query, parts.fragment)), decode_responses=True)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


def event(category: str, **fields):
    fields["event.category"] = category
    return decode_event(fields)


def test_lab_compose_and_vector_yaml_syntax():
    if not (LAB_DIR / "docker-compose.lab.yml").is_file():
        pytest.skip("Lab files are outside the backend test container; syntax is validated by the host compose command.")
    compose = yaml.safe_load((LAB_DIR / "docker-compose.lab.yml").read_text())
    vector = yaml.safe_load((LAB_DIR / "vector/vector.lab.yaml").read_text())
    assert "lab-nginx-proxy" in compose["services"]
    assert compose["networks"]["siem-victim-net"]["internal"] is True
    assert vector["sources"].keys() >= {"nginx_access", "linux_auth", "linux_exec", "linux_file_events"}
    assert vector["sinks"]["siem_http"]["uri"] == "http://app:8000/api/v1/ingest"


@pytest.mark.asyncio
async def test_lab_logs_decode_and_fire_expected_rules(redis_store):
    detection = Correlator(redis_store, load_rules(RULES_DIR))
    source_ip = "198.51.100.90"
    host = "lab-web-tier"

    # Nginx combined access lines: distinct 404 paths prime Rule 2003.
    fired = []
    for index in range(25):
        access_line = (
            f'{source_ip} - - [01/Dec/2026:12:00:00 +0000] '
            f'"GET /replay/missing-{index:02d} HTTP/1.1" 404 10 "-" "siem-lab-replay/1.0"'
        )
        fired.extend(await detection.evaluate(decode_event(access_line)))
    assert any(alert.rule_id == "2003" for alert in fired)

    sqli_line = (
        '198.51.100.91 - - [01/Dec/2026:12:00:01 +0000] '
        '"GET /?id=1%20UNION%20SELECT%20username,password HTTP/1.1" 200 20 "-" "siem-lab-replay/1.0"'
    )
    sqli = decode_event(sqli_line)
    assert sqli.http.path == "/?id=1%20UNION%20SELECT%20username,password"
    assert any(alert.rule_id == "4001" for alert in await detection.evaluate(sqli))

    upload = event("file", **{
        "source.ip": "198.51.100.92",
        "host.name": host,
        "file.path": "/var/www/html/hackable/uploads/lab-shell.php",
        "file.name": "lab-shell.php",
    })
    assert any(alert.rule_id == "4004" for alert in await detection.evaluate(upload))

    shell = event("process", **{
        "source.ip": "198.51.100.91",
        "host.name": "lab-linux-target",
        "user.name": "www-data",
        "process.name": "bash",
        "process.command_line": "bash -i /dev/tcp/127.0.0.1/4444",
    })
    shell_alerts = await detection.evaluate(shell)
    assert any(alert.rule_id == "6001" for alert in shell_alerts)

    child = event("process", **{
        "source.ip": "198.51.100.91",
        "host.name": "lab-linux-target",
        "user.name": "www-data",
        "process.name": "sh",
        "process.parent_name": "php-fpm",
        "process.command_line": "sh -c id",
    })
    child_alerts = await detection.evaluate(child)
    assert any(alert.rule_id == "6004" for alert in child_alerts)
    assert any(alert.rule_id == "9001" for alert in shell_alerts + child_alerts)


def test_lab_auth_and_structured_process_shapes_normalize():
    auth = decode_event("Dec 01 12:00:01 lab-linux-target sshd[4242]: Failed password for root from 198.51.100.90 port 2222 ssh2")
    assert auth.event_category == "authentication" and auth.source.ip == "198.51.100.90"

    process = decode_event({
        "host": {"name": "lab-linux-target", "os": "linux"},
        "source": {"ip": "198.51.100.90"},
        "user": {"name": "www-data"},
        "process": {"name": "sh", "parent_name": "php-fpm", "command_line": "sh -c id"},
        "event.category": "process",
    })
    assert process.process.name == "sh" and process.process.parent_name == "php-fpm"


def test_event_persistence_sanitizes_nuls_in_all_fields():
    normalized = event("web", **{
        "http.path": "/probe/\x00path",
        "host.name": "lab\x00web",
        "raw_log": "request\x00line",
        "labels": {"nested": ["value\x00with-nul"]},
    })
    row = _event_row(normalized)
    payload = json.loads(row["event_payload"])
    assert "\x00" not in row["http_path"] and row["http_path"] == "/probe/\\0path"
    assert "\x00" not in row["host_name"] and row["host_name"] == "lab\\0web"
    assert "\x00" not in row["raw_log"] and row["raw_log"] == "request\\0line"
    assert payload["labels"]["nested"] == ["value\\0with-nul"]


@pytest.mark.asyncio
async def test_lab_replay_generator_emits_multistage_rule_fixtures(redis_store, tmp_path, monkeypatch):
    if not (LAB_DIR / "telemetry/generate.py").is_file():
        pytest.skip("Lab generator is outside the backend test container.")
    monkeypatch.setenv("NGINX_LOG_DIR", str(tmp_path / "nginx"))
    monkeypatch.setenv("LINUX_LOG_DIR", str(tmp_path / "linux"))
    runpy.run_path(str(LAB_DIR / "telemetry/generate.py"), run_name="__main__")

    detection = Correlator(redis_store, load_rules(RULES_DIR))
    alerts = []
    paths = [
        tmp_path / "nginx/access.log",
        tmp_path / "linux/auth.log",
        tmp_path / "linux/exec.log",
        tmp_path / "linux/files.jsonl",
    ]
    for path in paths:
        for line in path.read_text().splitlines():
            alerts.extend(await detection.evaluate(decode_event(line)))

    fired = {alert.rule_id for alert in alerts}
    assert {"2003", "2004", "4001", "4002", "4003", "4004", "6001", "6002", "6004", "9001"} <= fired
    assert {"1001", "1004", "4005", "5001", "5004"} <= fired
