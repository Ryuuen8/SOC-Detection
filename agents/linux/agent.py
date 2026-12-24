from __future__ import annotations

import logging
import os
import queue
import signal
import socket
import threading
import time
from platform import machine, release
from typing import Any

from agents.linux.api import ApiClient
from agents.linux.buffer import OfflineBuffer
from agents.linux.collectors.auditd import AuditdCollector
from agents.linux.collectors.auth import AuthCollector
from agents.linux.config import AgentConfig, load_config
from agents.linux.responder import ActionError, Responder

logger = logging.getLogger("signalscope.agent")
AGENT_VERSION = "1.0.0"


def inventory(agent_version: str = AGENT_VERSION) -> dict[str, str]:
    return {
        "hostname": socket.gethostname(),
        "os": "linux",
        "os_version": release(),
        "agent_version": agent_version,
        "architecture": machine(),
    }


class SignalScopeAgent:
    def __init__(self, config: AgentConfig, api: ApiClient | None = None, buffer: OfflineBuffer | None = None):
        self.config = config
        self.api = api or ApiClient(config.api_url, config.agent_id, config.api_key)
        self.buffer = buffer or OfflineBuffer(config.buffer_db_path)
        self.responder = Responder(config.allow_active_response, lease_store=self.buffer)
        self.events: queue.Queue[dict[str, Any]] = queue.Queue()
        self.stop_event = threading.Event()
        self.collectors = [AuditdCollector(self.events), AuthCollector(self.events)]
        self.collector_threads: list[threading.Thread] = []

    def start_collectors(self) -> None:
        for collector in self.collectors:
            thread = threading.Thread(target=collector.run, args=(self.stop_event,), daemon=True)
            thread.start()
            self.collector_threads.append(thread)

    def upload(self, events: list[dict[str, Any]]) -> None:
        self.buffer.flush(self.api.ingest)
        try:
            status = self.api.ingest(events)
        except (OSError, TimeoutError) as exc:
            logger.warning("Ingest unavailable; queueing %d events: %s", len(events), exc)
            self.buffer.enqueue(events)
            return
        if status not in {200, 202}:
            logger.error("Ingest returned HTTP %d; queueing %d events", status, len(events))
            self.buffer.enqueue(events)

    def control_cycle(self) -> None:
        try:
            self.api.heartbeat(inventory())
        except (OSError, TimeoutError, RuntimeError) as exc:
            logger.warning("Heartbeat failed: %s", exc)
        try:
            self.api.sync_config()
        except (OSError, TimeoutError, RuntimeError, ValueError) as exc:
            logger.warning("Configuration sync failed: %s", exc)
        try:
            tasks = self.api.pending_actions()
        except (OSError, TimeoutError, RuntimeError, ValueError) as exc:
            logger.warning("Pending action poll failed: %s", exc)
            return
        for task in tasks:
            task_id = task.get("task_id")
            if not isinstance(task_id, str) or task.get("agent_id") != self.config.agent_id:
                logger.error("Ignoring malformed or incorrectly scoped response task")
                continue
            try:
                result = self.responder.execute(task.get("action", ""), task.get("parameters") or {})
                status = "failed" if result["status"] == "failed" else "completed"
                message = result.get("result_message", "")
            except (ActionError, OSError, RuntimeError, TypeError) as exc:
                status, message = "failed", str(exc)
            try:
                response = self.api.acknowledge(task_id, status, message)
                if response.status not in {200, 202}:
                    logger.error("Acknowledging task %s returned HTTP %d", task_id, response.status)
            except (OSError, TimeoutError, RuntimeError) as exc:
                logger.error("Could not acknowledge task %s: %s", task_id, exc)

    def run(self) -> None:
        self.start_collectors()
        next_heartbeat = 0.0
        try:
            while not self.stop_event.is_set():
                batch_size = self._config_int("batch_size", 100, 1, 1000)
                batch = []
                while len(batch) < batch_size:
                    try:
                        batch.append(self.events.get_nowait())
                    except queue.Empty:
                        break
                if batch:
                    self.upload(batch)
                self.buffer.flush(self.api.ingest)
                now = time.monotonic()
                if now >= next_heartbeat:
                    self.control_cycle()
                    interval = self._config_int(
                        "heartbeat_interval_seconds", self.config.heartbeat_interval, 5, 3600
                    )
                    next_heartbeat = now + interval
                self.stop_event.wait(1)
        finally:
            self.stop_event.set()
            for thread in self.collector_threads:
                thread.join(timeout=2)
            while True:
                batch = []
                while len(batch) < 100:
                    try:
                        batch.append(self.events.get_nowait())
                    except queue.Empty:
                        break
                if not batch:
                    break
                self.buffer.enqueue(batch)

    def _config_int(self, key: str, fallback: int, minimum: int, maximum: int) -> int:
        value = self.api.config.get(key, fallback)
        if isinstance(value, bool) or not isinstance(value, int):
            return fallback
        return min(maximum, max(minimum, value))


def main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper(), format="%(asctime)s %(levelname)s %(message)s")
    config = load_config()
    agent = SignalScopeAgent(config)

    def stop(signum, _frame) -> None:
        logger.info("Received signal %s; stopping", signum)
        agent.stop_event.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    agent.run()


if __name__ == "__main__":
    main()
