"""Allowlisted agent response task validation and Redis dispatch."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select

from app.alerts.store import AgentRow, AgentTaskRow, SessionLocal

TASK_QUEUE_TTL_SECONDS = 24 * 60 * 60
ALLOWED_ACTIONS = {"block_ip", "unblock_ip", "kill_process", "isolate_host", "release_host", "collect_diagnostics"}


def validate_action(action: str, parameters: dict[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize a task without ever accepting a shell command."""
    if action not in ALLOWED_ACTIONS:
        raise HTTPException(status_code=422, detail="Action is not in the active response allowlist")
    params = dict(parameters)
    if action in {"block_ip", "unblock_ip"}:
        unknown = set(params) - {"ip", "target", "ttl_seconds", "allow_self_lockout"}
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unsupported IP action parameters: {', '.join(sorted(unknown))}")
        value = params.get("ip", params.get("target"))
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="A valid IPv4 or IPv6 target is required") from exc
        allow_self_lockout = params.get("allow_self_lockout", False)
        if not isinstance(allow_self_lockout, bool):
            raise HTTPException(status_code=422, detail="allow_self_lockout must be a boolean")
        if action == "block_ip" and (address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified) and not allow_self_lockout:
            raise HTTPException(status_code=422, detail="Blocking a private, loopback, link-local, or unspecified address requires allow_self_lockout=true")
        normalized: dict[str, Any] = {"ip": str(address)}
        if action == "block_ip":
            ttl = params.get("ttl_seconds", 3600)
            if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 86400:
                raise HTTPException(status_code=422, detail="ttl_seconds must be an integer between 1 and 86400")
            normalized["ttl_seconds"] = ttl
        if allow_self_lockout:
            normalized["allow_self_lockout"] = True
        return normalized
    if action == "kill_process":
        if set(params) not in ({"pid"}, {"target"}):
            raise HTTPException(status_code=422, detail="kill_process requires either a positive pid or a process-name target")
        if "pid" in params:
            pid = params["pid"]
            if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 2**31 - 1:
                raise HTTPException(status_code=422, detail="pid must be a positive 32-bit integer")
            return {"pid": pid}
        target = params["target"]
        if not isinstance(target, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", target):
            raise HTTPException(status_code=422, detail="target must be a valid process name")
        return {"target": target}
    if params:
        raise HTTPException(status_code=422, detail=f"{action} does not accept parameters")
    return {}


def task_payload(row: AgentTaskRow) -> dict[str, Any]:
    return {"task_id": row.task_id, "agent_id": row.agent_id, "action": row.action,
            "parameters": json.loads(row.parameters_json or "{}"), "alert_id": row.alert_id,
            "status": row.status, "result_message": row.result_message,
            "created_at": row.created_at, "acknowledged_at": row.acknowledged_at,
            "completed_at": row.completed_at}


async def dispatch_task(redis_client: Any, *, agent_id: str, action: str, parameters: dict[str, Any], alert_id: str | None = None) -> AgentTaskRow:
    if os.getenv("ALLOW_ACTIVE_RESPONSE", "false").strip().lower() not in {"1", "true", "yes", "on"}:
        raise HTTPException(status_code=403, detail="Active response is disabled by configuration")
    normalized = validate_action(action, parameters)
    async with SessionLocal() as session:
        agent = await session.get(AgentRow, agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        if not agent.is_active:
            raise HTTPException(status_code=409, detail="Agent is inactive")
        row = AgentTaskRow(task_id=str(uuid.uuid4()), agent_id=agent_id, action=action,
                           parameters_json=json.dumps(normalized, separators=(",", ":")),
                           alert_id=alert_id, status="pending", created_at=datetime.now(timezone.utc))
        session.add(row)
        await session.commit()
        await session.refresh(row)
    payload = json.dumps(task_payload(row), separators=(",", ":"), default=str)
    queue = f"agent:tasks:{agent_id}"
    await redis_client.lpush(queue, row.task_id)
    await redis_client.expire(queue, TASK_QUEUE_TTL_SECONDS)
    # Keep the existing global response channel and add an agent-specific stream for subscribers.
    await redis_client.publish(f"soc:agent:response:{agent_id}", payload)
    await redis_client.publish("siem:active-response", payload)
    return row


async def pending_tasks(redis_client: Any, agent_id: str) -> list[AgentTaskRow]:
    async with SessionLocal() as session:
        rows = list((await session.scalars(select(AgentTaskRow).where(
            AgentTaskRow.agent_id == agent_id, AgentTaskRow.status == "pending"
        ).order_by(AgentTaskRow.created_at, AgentTaskRow.task_id))).all())
        for row in rows:
            row.status = "dispatched"
        await session.commit()
    if rows:
        queue = f"agent:tasks:{agent_id}"
        for row in rows:
            await redis_client.lrem(queue, 0, row.task_id)
    return rows
