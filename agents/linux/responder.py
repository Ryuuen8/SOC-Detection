from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any


class ActionError(ValueError):
    pass


class Responder:
    ACTIONS = {"block_ip", "unblock_ip", "kill_process", "collect_diagnostics"}

    def __init__(self, allow_active_response: bool = False, lease_store=None):
        self.allow_active_response = allow_active_response
        self.lease_store = lease_store
        self._timers: dict[str, threading.Timer] = {}
        self._timer_lock = threading.Lock()
        self.logger = logging.getLogger("signalscope.agent.responder")
        if self.lease_store is not None:
            self.restore_leases()

    def restore_leases(self) -> None:
        for address, expires_at in self.lease_store.firewall_leases():
            self._schedule_expiration(address, expires_at)

    @classmethod
    def validate(cls, action: str, parameters: dict[str, Any]) -> dict[str, Any]:
        if action not in cls.ACTIONS:
            raise ActionError("Action is not supported by the Linux agent")
        params = dict(parameters)
        if action in {"block_ip", "unblock_ip"}:
            if set(params) - {"ip", "target", "ttl_seconds", "allow_self_lockout"}:
                raise ActionError("Unsupported IP action parameters")
            try:
                address = ipaddress.ip_address(params.get("ip", params.get("target")))
            except (TypeError, ValueError) as exc:
                raise ActionError("A valid IP address is required") from exc
            allow_self_lockout = params.get("allow_self_lockout", False)
            if not isinstance(allow_self_lockout, bool):
                raise ActionError("allow_self_lockout must be a boolean")
            if action == "block_ip" and (address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified) and not allow_self_lockout:
                raise ActionError("Blocking a private, loopback, link-local, or unspecified address requires allow_self_lockout=true")
            normalized = {"ip": str(address)}
            if action == "block_ip":
                ttl = params.get("ttl_seconds", 3600)
                if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 86400:
                    raise ActionError("ttl_seconds must be an integer between 1 and 86400")
                normalized["ttl_seconds"] = ttl
            if allow_self_lockout:
                normalized["allow_self_lockout"] = True
            return normalized
        if action == "kill_process":
            if set(params) not in ({"pid"}, {"target"}):
                raise ActionError("kill_process requires either pid or target")
            if "pid" in params:
                pid = params["pid"]
                if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 2**31 - 1:
                    raise ActionError("pid must be a positive 32-bit integer")
                return {"pid": pid}
            target = params["target"]
            if not isinstance(target, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", target):
                raise ActionError("target must be a valid process name")
            return {"target": target}
        if params:
            raise ActionError(f"{action} does not accept parameters")
        return {}

    def execute(self, action: str, parameters: dict[str, Any]) -> dict[str, str]:
        params = self.validate(action, parameters)
        if not self.allow_active_response:
            return {"status": "dry_run", "result_message": f"Would execute {action}"}
        if action in {"block_ip", "unblock_ip"}:
            return self._firewall(action, params)
        if action == "kill_process":
            return self._kill(params)
        return {"status": "completed", "result_message": json.dumps(self._diagnostics(), separators=(",", ":"))}

    def _firewall(self, action: str, params: dict[str, Any]) -> dict[str, str]:
        address = params["ip"]
        if action == "block_ip" and self.lease_store is None:
            raise ActionError("Durable firewall lease storage is required for block_ip")
        if action == "block_ip":
            expires_at = time.time() + params["ttl_seconds"]
            try:
                self.lease_store.save_firewall_lease(address, expires_at)
                self._apply_firewall_rule(action, address)
            except Exception:
                self.lease_store.delete_firewall_lease(address)
                raise
            self._schedule_expiration(address, expires_at)
        else:
            self._apply_firewall_rule(action, address)
        if action == "unblock_ip" and self.lease_store is not None:
            self.lease_store.delete_firewall_lease(address)
            with self._timer_lock:
                timer = self._timers.pop(address, None)
            if timer:
                timer.cancel()
        return {"status": "completed", "result_message": f"{action} applied for {address}"}

    @staticmethod
    def _apply_firewall_rule(action: str, address: str) -> None:
        ufw = shutil.which("ufw")
        if ufw:
            operation = ["--force", "delete", "deny", "from", address, "to", "any"] if action == "unblock_ip" else ["insert", "1", "deny", "from", address, "to", "any"]
            command = [ufw, *operation]
        else:
            binary = shutil.which("ip6tables" if ":" in address else "iptables")
            if not binary:
                raise ActionError("Neither ufw nor the matching iptables binary is installed")
            operation = ["-D", "INPUT", "-s", address, "-j", "DROP"] if action == "unblock_ip" else ["-I", "INPUT", "-s", address, "-j", "DROP"]
            command = [binary, *operation]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
        if result.returncode:
            raise ActionError(f"Firewall command failed: {result.stderr.strip()[:500]}")

    def _schedule_expiration(self, address: str, expires_at: float) -> None:
        delay = max(0, expires_at - time.time())
        timer = threading.Timer(delay, self._expire_lease, args=(address,))
        timer.daemon = True
        with self._timer_lock:
            previous = self._timers.pop(address, None)
            if previous:
                previous.cancel()
            self._timers[address] = timer
        timer.start()

    def _expire_lease(self, address: str) -> None:
        try:
            self._apply_firewall_rule("unblock_ip", address)
            self.lease_store.delete_firewall_lease(address)
        except Exception:
            self.logger.exception("Could not expire firewall block for %s", address)
            self._schedule_expiration(address, time.time() + 60)
            return
        with self._timer_lock:
            self._timers.pop(address, None)

    @staticmethod
    def _kill(params: dict[str, Any]) -> dict[str, str]:
        if "pid" in params:
            pid = params["pid"]
        else:
            lookup = subprocess.run(["pgrep", "-x", params["target"]], capture_output=True, text=True, timeout=5, check=False)
            pids = [int(value) for value in lookup.stdout.split() if value.isdigit()]
            if lookup.returncode not in {0, 1}:
                raise ActionError("Could not resolve process target")
            if len(pids) != 1:
                raise ActionError("Process target must match exactly one process")
            pid = pids[0]
        if pid in {1, os.getpid()}:
            raise ActionError("Refusing to terminate PID 1 or the agent process")
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as exc:
            raise ActionError(f"Could not terminate process: {exc.strerror}") from exc
        return {"status": "completed", "result_message": f"SIGTERM sent to PID {pid}"}

    @staticmethod
    def _diagnostics() -> dict[str, Any]:
        disk = shutil.disk_usage("/")
        system = os.uname()
        return {
            "hostname": socket.gethostname(),
            "os": system.sysname,
            "release": system.release,
            "architecture": system.machine,
            "disk_root_bytes": {"total": disk.total, "used": disk.used, "free": disk.free},
            "load_average": list(os.getloadavg()) if hasattr(os, "getloadavg") else None,
        }
