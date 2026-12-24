from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agents.linux.agent import SignalScopeAgent
from agents.linux.api import ApiClient
from agents.linux.buffer import OfflineBuffer
from agents.linux.collectors.auditd import parse_audit_line
from agents.linux.collectors.auth import parse_auth_line
from agents.linux.collectors.tail import tail_file
from agents.linux.config import AgentConfig
from agents.linux.responder import ActionError, Responder
from app.schemas.events import SecurityEvent


def test_agent_upload_buffers_503_and_delivers_after_recovery(tmp_path):
    class MockApi:
        def __init__(self):
            self.statuses = iter([503, 202])

        def ingest(self, _events):
            return next(self.statuses)

    buffer = OfflineBuffer(tmp_path / "offline.sqlite3")
    agent = SignalScopeAgent(
        AgentConfig("http://localhost", "agent-1", "key"),
        api=MockApi(),
        buffer=buffer,
    )
    event = {"event_id": "queued"}

    agent.upload([event])
    assert buffer.pending_count() == 1
    assert buffer.flush(agent.api.ingest) == 1
    assert buffer.pending_count() == 0


def test_offline_buffer_retries_fifo_and_drains_after_recovery(tmp_path):
    buffer = OfflineBuffer(tmp_path / "events.sqlite3")
    batches = [[{"event_id": "first"}], [{"event_id": "second"}]]
    for batch in batches:
        assert buffer.enqueue(batch)
    responses = iter([ConnectionError("offline"), 503, 202, 202])
    sent = []

    def send(batch):
        sent.append(batch)
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    assert buffer.flush(send) == 0
    assert buffer.pending_count() == 2
    assert buffer.flush(send) == 0
    assert buffer.flush(send) == 2
    assert sent == [batches[0], batches[0], batches[0], batches[1]]
    assert buffer.pending_count() == 0


def test_auditd_and_auth_parsers_emit_schema_valid_security_events():
    execve = parse_audit_line(
        'type=EXECVE msg=audit(1700000000.125:77): argc=3 a0="curl" a1="-I" a2="https://example.test"'
    )
    syscall = parse_audit_line(
        'type=SYSCALL msg=audit(1700000000.125:78): arch=c000003e syscall=59 comm="curl" exe="/usr/bin/curl"'
    )
    auth = parse_auth_line("Dec 23 10:00:00 node sshd[123]: Failed password for root from 203.0.113.12 port 22 ssh2")

    assert execve and execve["process"]["command_line"] == "curl -I https://example.test"
    assert syscall and syscall["process"]["executable"] == "/usr/bin/curl"
    assert auth and auth["source"]["ip"] == "203.0.113.12"
    for event in (execve, syscall, auth):
        assert SecurityEvent.model_validate(event)


def test_log_tailer_drains_old_inode_before_following_rotated_file(tmp_path):
    log_path = tmp_path / "audit.log"
    rotated_path = tmp_path / "audit.log.1"
    log_path.write_text("already-present\n")
    stop_event = threading.Event()
    lines = tail_file(log_path, stop_event, poll_interval=0.005)

    def append_initial():
        time.sleep(0.02)
        with log_path.open("a") as stream:
            stream.write("before-rotation\n")

    writer = threading.Thread(target=append_initial)
    writer.start()
    assert next(lines) == "before-rotation"
    writer.join()

    log_path.rename(rotated_path)
    log_path.write_text("new-inode\n")
    with rotated_path.open("a") as stream:
        stream.write("late-old-inode\n")
    assert next(lines) == "late-old-inode"
    assert next(lines) == "new-inode"
    stop_event.set()
    lines.close()


def test_responder_rejects_non_allowlisted_actions_and_dry_runs_without_host_changes(monkeypatch):
    responder = Responder()
    with pytest.raises(ActionError):
        responder.execute("run_command", {"command": "id"})
    with pytest.raises(ActionError):
        responder.execute("block_ip", {"ip": "not-an-ip"})

    def no_host_change(*_args, **_kwargs):
        pytest.fail("dry-run must not modify host state")

    monkeypatch.setattr("agents.linux.responder.subprocess.run", no_host_change)
    monkeypatch.setattr("agents.linux.responder.os.kill", no_host_change)
    assert responder.execute("block_ip", {"ip": "8.8.8.8", "ttl_seconds": 300}) == {
        "status": "dry_run", "result_message": "Would execute block_ip"
    }
    assert responder.execute("collect_diagnostics", {}) == {
        "status": "dry_run", "result_message": "Would execute collect_diagnostics"
    }


def test_control_round_trip_heartbeat_config_pending_task_and_ack():
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def respond(self, status, body):
            encoded = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append((self.path, self.headers.get("If-None-Match"), payload))
            if self.path.endswith("/heartbeat"):
                self.respond(200, {"status": "ok"})
            elif self.path.endswith("/ack"):
                self.respond(200, {"status": payload["status"]})
            else:
                self.respond(404, {})

        def do_GET(self):
            calls.append((self.path, self.headers.get("If-None-Match"), None))
            if self.path.endswith("/config"):
                self.respond(200, {"etag": "etag-v1", "config": {"batch_size": 10}})
            elif self.path.endswith("/actions/pending"):
                self.respond(200, [{
                    "task_id": "task-1", "agent_id": "agent-1",
                    "action": "collect_diagnostics", "parameters": {}
                }])
            else:
                self.respond(404, {})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}"
        client = ApiClient(base_url, "agent-1", "test-key")
        agent = SignalScopeAgent(
            AgentConfig(base_url, "agent-1", "test-key", buffer_db_path=":memory:"),
            api=client, buffer=OfflineBuffer(":memory:")
        )
        agent.control_cycle()
        agent.control_cycle()
        paths = [call[0] for call in calls]
        assert paths.count("/api/v1/agents/agent-1/heartbeat") == 2
        assert paths.count("/api/v1/agents/agent-1/config") == 2
        assert paths.count("/api/v1/agents/agent-1/actions/pending") == 2
        assert paths.count("/api/v1/agents/agent-1/actions/task-1/ack") == 2
        config_calls = [call for call in calls if call[0].endswith("/config")]
        assert config_calls[0][1] is None
        assert config_calls[1][1] == '"etag-v1"'
        ack = next(call[2] for call in calls if call[0].endswith("/ack"))
        assert ack["status"] == "completed"
        assert "Would execute collect_diagnostics" in ack["result_message"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
