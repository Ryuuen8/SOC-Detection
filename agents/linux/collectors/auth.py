from __future__ import annotations

import re
import select
import socket
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .tail import tail_file

_SSH_AUTH = re.compile(r"\b(Failed|Accepted) password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)")
_SSH_INVALID = re.compile(r"\bInvalid user (\S+) from ([0-9a-fA-F:.]+)")
_SUDO = re.compile(r"\bsudo(?:\[\d+\])?:\s*(\S+)\s*:.*?\bCOMMAND=(.*)$")
_SYSLOG_TIME = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def _timestamp(line: str) -> str:
    match = _SYSLOG_TIME.match(line)
    if match:
        try:
            parsed = datetime.strptime(f"{datetime.now().year} {match.group(1)}", "%Y %b %d %H:%M:%S")
            return parsed.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            pass
    return datetime.now(timezone.utc).isoformat()


def parse_auth_line(line: str, hostname: str | None = None) -> dict[str, Any] | None:
    outcome = "unknown"
    action = None
    user = None
    source_ip = None
    process_name = "sshd"
    command_line = None

    match = _SSH_AUTH.search(line)
    if match:
        outcome = "failure" if match.group(1) == "Failed" else "success"
        user, source_ip = match.group(2), match.group(3)
        action = "ssh_authentication"
    else:
        match = _SSH_INVALID.search(line)
        if match:
            outcome, user, source_ip = "failure", match.group(1), match.group(2)
            action = "ssh_authentication"
        else:
            match = _SUDO.search(line)
            if not match:
                return None
            process_name, user, command_line = "sudo", match.group(1), match.group(2).strip()
            outcome, action = "success", "sudo_command"

    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": _timestamp(line),
        "host": {"name": hostname or socket.gethostname(), "os": "linux"},
        "source": {"ip": source_ip},
        "process": {"name": process_name, "command_line": command_line},
        "user": {"name": user},
        "event.category": "authentication",
        "event.outcome": outcome,
        "event.action": action,
        "event.code": "sudo" if process_name == "sudo" else "sshd",
        "raw_log": line,
    }


class AuthCollector:
    def __init__(self, output, paths: tuple[str, ...] = ("/var/log/auth.log", "/var/log/secure")):
        self.output = output
        self.paths = paths

    def run(self, stop_event) -> None:
        available = next((Path(path) for path in self.paths if Path(path).is_file()), None)
        if available is not None:
            for line in tail_file(available, stop_event):
                event = parse_auth_line(line)
                if event is not None:
                    self.output.put(event)
            return
        self._journal(stop_event)

    def _journal(self, stop_event) -> None:
        command = ["journalctl", "--follow", "--output=short-iso", "--no-pager", "-u", "sshd", "-u", "ssh", "-u", "sudo"]
        while not stop_event.is_set():
            try:
                process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
            except (FileNotFoundError, PermissionError):
                stop_event.wait(5)
                return
            try:
                while not stop_event.is_set():
                    if process.stdout is None:
                        break
                    ready, _, _ = select.select([process.stdout], [], [], 0.5)
                    if not ready:
                        if process.poll() is not None:
                            break
                        continue
                    line = process.stdout.readline()
                    if not line:
                        break
                    event = parse_auth_line(line)
                    if event is not None:
                        self.output.put(event)
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            stop_event.wait(1)
