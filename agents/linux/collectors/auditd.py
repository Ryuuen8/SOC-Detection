from __future__ import annotations

import re
import shlex
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .tail import tail_file

_AUDIT_FIELD = re.compile(r'([A-Za-z0-9_]+)=("(?:\\.|[^"])*"|[^\s]+)')
_AUDIT_ID = re.compile(r"audit\((\d+(?:\.\d+)?):(\d+)\)")


def _fields(line: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, raw_value in _AUDIT_FIELD.findall(line):
        if raw_value.startswith('"'):
            try:
                parsed = shlex.split(raw_value)
                result[key] = parsed[0] if parsed else ""
            except ValueError:
                result[key] = raw_value.strip('"')
        else:
            result[key] = raw_value
    return result


def parse_audit_line(line: str, hostname: str | None = None) -> dict[str, Any] | None:
    match = re.search(r"\btype=(EXECVE|SYSCALL)\b", line)
    if not match:
        return None
    code = match.group(1)
    fields = _fields(line)
    arguments = []
    for key, value in fields.items():
        arg_match = re.fullmatch(r"a(\d+)", key)
        if arg_match:
            arguments.append((int(arg_match.group(1)), value))
    command_line = shlex.join(value for _, value in sorted(arguments))
    executable = fields.get("exe") or (arguments[0][1] if arguments else fields.get("comm"))
    if not command_line:
        command_line = executable or ""
    timestamp = datetime.now(timezone.utc)
    audit_id = _AUDIT_ID.search(line)
    if audit_id:
        try:
            timestamp = datetime.fromtimestamp(float(audit_id.group(1)), timezone.utc)
        except (OverflowError, OSError, ValueError):
            pass
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": timestamp.isoformat(),
        "host": {"name": hostname or socket.gethostname(), "os": "linux"},
        "process": {
            "name": fields.get("comm") or Path(executable or "").name or None,
            "executable": executable,
            "command_line": command_line,
        },
        "event.category": "process",
        "event.outcome": "unknown",
        "event.action": "process_execution" if code == "EXECVE" else "audit_syscall",
        "event.code": code,
        "raw_log": line,
        "labels": {"audit_serial": audit_id.group(2)} if audit_id else {},
    }


class AuditdCollector:
    def __init__(self, output, path: str | Path = "/var/log/audit/audit.log"):
        self.output = output
        self.path = path

    def run(self, stop_event) -> None:
        for line in tail_file(self.path, stop_event):
            event = parse_audit_line(line)
            if event is not None:
                self.output.put(event)
