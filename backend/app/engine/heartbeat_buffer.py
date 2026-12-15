"""Coalesce frequent agent heartbeats in Redis and flush them in batches."""
from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import case, func, update

from app.alerts.store import AgentRow, SessionLocal

logger = logging.getLogger("siem.heartbeat")
AGENT_HEARTBEAT_FLUSH_INTERVAL_SECONDS = max(1, int(os.getenv("AGENT_HEARTBEAT_FLUSH_INTERVAL_SECONDS", "15")))
HEARTBEAT_FIELDS = ("last_seen", "hostname", "os", "os_version", "agent_version", "architecture")

_RECORD_HEARTBEAT = """
local values = cjson.decode(ARGV[1])
for field, value in pairs(values) do
  redis.call('HSET', KEYS[2], field, value)
end
redis.call('SADD', KEYS[1], ARGV[2])
return 1
"""

_DRAIN_HEARTBEATS = """
local ids = redis.call('SMEMBERS', KEYS[1])
local result = {}
for _, agent_id in ipairs(ids) do
  local hash_key = ARGV[1] .. agent_id
  local values = redis.call('HGETALL', hash_key)
  local record = {agent_id = agent_id, values = {}}
  for i = 1, #values, 2 do record.values[values[i]] = values[i + 1] end
  table.insert(result, cjson.encode(record))
  redis.call('SREM', KEYS[1], agent_id)
end
return result
"""


def _utc(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


async def enqueue_heartbeat(redis_client: Any, agent_id: str, metadata: dict[str, Any] | None = None, *, seen_at: datetime | None = None) -> str:
    values: dict[str, str] = {"last_seen": (seen_at or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()}
    for field in HEARTBEAT_FIELDS[1:]:
        value = (metadata or {}).get(field)
        if value is not None:
            values[field] = str(value)
    await redis_client.eval(_RECORD_HEARTBEAT, 2, "agent:hb:dirty", f"agent:hb:meta:{agent_id}", json.dumps(values), agent_id)
    return values["last_seen"]


async def get_heartbeat_overrides(redis_client: Any, agent_ids: list[str]) -> dict[str, dict[str, Any]]:
    if not agent_ids or redis_client is None:
        return {}
    pipe = redis_client.pipeline(transaction=False)
    for agent_id in agent_ids:
        pipe.hgetall(f"agent:hb:meta:{agent_id}")
    result: dict[str, dict[str, Any]] = {}
    for agent_id, values in zip(agent_ids, await pipe.execute()):
        if values:
            result[agent_id] = values
    return result


async def effective_last_seen(redis_client: Any, agent_id: str, db_last_seen: datetime | None) -> datetime | None:
    override = await get_heartbeat_overrides(redis_client, [agent_id])
    redis_seen = _utc(override.get(agent_id, {}).get("last_seen"))
    db_seen = _utc(db_last_seen)
    if redis_seen is None:
        return db_seen
    if db_seen is None or redis_seen > db_seen:
        return redis_seen
    return db_seen


async def flush_heartbeats_now(redis_client: Any) -> int:
    """Drain the dirty set and persist all current heartbeat values atomically."""
    records = [json.loads(item) for item in await redis_client.eval(_DRAIN_HEARTBEATS, 1, "agent:hb:dirty", "agent:hb:meta:")]
    if not records:
        return 0
    now = datetime.now(timezone.utc)
    valid = []
    for record in records:
        values = record.get("values") or {}
        seen = _utc(values.get("last_seen"))
        if seen:
            valid.append((record["agent_id"], seen, values))
    if not valid:
        return 0
    ids = [agent_id for agent_id, _, _ in valid]
    seen_case = case({agent_id: seen for agent_id, seen, _ in valid}, value=AgentRow.agent_id, else_=AgentRow.last_seen)
    values: dict[str, Any] = {
        "last_seen": seen_case,
        "first_seen": func.coalesce(AgentRow.first_seen, seen_case),
        "updated_at": now,
    }
    for field in HEARTBEAT_FIELDS[1:]:
        mapping = {agent_id: record_values[field] for agent_id, _, record_values in valid if record_values.get(field) is not None}
        if mapping:
            values[field] = case(mapping, value=AgentRow.agent_id, else_=getattr(AgentRow, field))
    try:
        async with SessionLocal() as session:
            async with session.begin():
                await session.execute(update(AgentRow).where(AgentRow.agent_id.in_(ids)).values(**values))
    except Exception:
        await redis_client.sadd("agent:hb:dirty", *ids)
        raise
    return len(valid)


async def run_heartbeat_flusher(redis_client: Any) -> None:
    while True:
        try:
            await asyncio.sleep(AGENT_HEARTBEAT_FLUSH_INTERVAL_SECONDS)
            await flush_heartbeats_now(redis_client)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Could not flush buffered agent heartbeats")
