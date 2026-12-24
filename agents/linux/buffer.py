from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class OfflineBuffer:
    """Durable FIFO queue of complete ingest batches."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._uri = self.path == ":memory:"
        self._database = f"file:signalscope-{id(self)}?mode=memory&cache=shared" if self._uri else self.path
        self._memory_anchor = sqlite3.connect(self._database, uri=True, check_same_thread=False) if self._uri else None
        if not self._uri:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS batches ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS firewall_leases ("
                "ip TEXT PRIMARY KEY, expires_at REAL NOT NULL)"
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._database, timeout=10, uri=self._uri)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def enqueue(self, events: list[dict[str, Any]]) -> int:
        if not events:
            raise ValueError("Cannot queue an empty event batch")
        payload = json.dumps(events, separators=(",", ":"), ensure_ascii=False)
        with self._lock, self._connect() as connection:
            cursor = connection.execute("INSERT INTO batches(payload) VALUES (?)", (payload,))
            return int(cursor.lastrowid)

    def pending_count(self) -> int:
        with self._lock, self._connect() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM batches").fetchone()[0])

    def save_firewall_lease(self, ip: str, expires_at: float) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO firewall_leases(ip, expires_at) VALUES (?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET expires_at = excluded.expires_at",
                (ip, expires_at),
            )

    def firewall_leases(self) -> list[tuple[str, float]]:
        with self._lock, self._connect() as connection:
            return [(row["ip"], row["expires_at"]) for row in connection.execute(
                "SELECT ip, expires_at FROM firewall_leases ORDER BY expires_at"
            )]

    def delete_firewall_lease(self, ip: str) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM firewall_leases WHERE ip = ?", (ip,))

    def flush(self, send: Callable[[list[dict[str, Any]]], int], max_batches: int = 100) -> int:
        """Send and remove accepted batches, stopping at the first failure."""
        delivered = 0
        for _ in range(max_batches):
            with self._lock, self._connect() as connection:
                row = connection.execute("SELECT id, payload FROM batches ORDER BY id LIMIT 1").fetchone()
            if row is None:
                break
            try:
                status = send(json.loads(row["payload"]))
            except (OSError, TimeoutError):
                break
            if status not in {200, 202}:
                break
            with self._lock, self._connect() as connection:
                connection.execute("DELETE FROM batches WHERE id = ?", (row["id"],))
            delivered += 1
        return delivered
