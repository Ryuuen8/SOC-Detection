"""Periodic detection of enrolled agents that stopped reporting."""
from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from app.alerts.store import AgentRow, SessionLocal
from app.engine.heartbeat_buffer import get_heartbeat_overrides

logger = logging.getLogger("siem.staleness")
AGENT_HEARTBEAT_TIMEOUT_SECONDS = max(1, int(os.getenv("AGENT_HEARTBEAT_TIMEOUT_SECONDS", "300")))
AGENT_STALENESS_SCAN_INTERVAL_SECONDS = max(1, int(os.getenv("AGENT_STALENESS_SCAN_INTERVAL_SECONDS", "60")))


async def scan_once(redis_client: Any, timeout_seconds: int | None = None) -> list[str]:
    """Queue one synthetic event for each newly stale active agent."""
    timeout = timeout_seconds or AGENT_HEARTBEAT_TIMEOUT_SECONDS
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=timeout)
    async with SessionLocal() as session:
        agents = (await session.scalars(select(AgentRow).where(AgentRow.is_active.is_(True)))).all()
        overrides = await get_heartbeat_overrides(redis_client, [agent.agent_id for agent in agents])
        newly_disconnected = []
        for agent in agents:
            db_seen = agent.last_seen.replace(tzinfo=timezone.utc) if agent.last_seen and agent.last_seen.tzinfo is None else agent.last_seen
            redis_value = overrides.get(agent.agent_id, {}).get("last_seen")
            redis_seen = datetime.fromisoformat(redis_value) if redis_value else None
            if redis_seen and redis_seen.tzinfo is None:
                redis_seen = redis_seen.replace(tzinfo=timezone.utc)
            seen = max((value for value in (db_seen, redis_seen) if value is not None), default=None)
            if seen is None or seen >= cutoff:
                continue
            key = f"agent:disconnected_alerted:{agent.agent_id}"
            claimed = await redis_client.set(key, "1", nx=True)
            if not claimed:
                continue
            event = {
                "agent_id": agent.agent_id,
                "host": {"name": agent.hostname or agent.name, "os": agent.os or "unknown"},
                "event": {"category": "agent", "action": "agent_disconnected", "outcome": "failure"},
            }
            envelope = {"transport": "agent_staleness", "agent_id": agent.agent_id, "source_name": agent.name,
                        "received_at": datetime.now(timezone.utc).isoformat(), "raw": json.dumps(event, separators=(",", ":"))}
            try:
                await redis_client.xadd("stream:raw_events", {"payload": json.dumps(envelope, separators=(",", ":"))})
            except Exception:
                await redis_client.delete(key)
                raise
            newly_disconnected.append(agent.agent_id)
        return newly_disconnected


async def run_staleness_scanner(redis_client: Any) -> None:
    while True:
        try:
            await scan_once(redis_client)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Agent staleness scan failed")
        await asyncio.sleep(AGENT_STALENESS_SCAN_INTERVAL_SECONDS)
