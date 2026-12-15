from __future__ import annotations

import json
import hashlib
import os
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.exc import IntegrityError

from app.alerts.store import AgentConfigRow, AgentRow, AgentTaskRow, AlertRow, ApiKeyRow, SessionLocal, create_agent_record, hash_api_key, remove_agent_record, rotate_api_key, search_events, touch_agent_record, update_agent_record
from app.core.security import ApiKeyPrincipal, authenticate, enforce_ingest_rate_limit, require_admin, require_agent_read, require_agent_write
from app.engine.active_response import dispatch_task, pending_tasks, task_payload
from app.engine.heartbeat_buffer import enqueue_heartbeat
from app.engine.heartbeat_buffer import get_heartbeat_overrides

router = APIRouter(prefix="/api/v1/agents", tags=["agents"])
group_router = APIRouter(prefix="/api/v1/agent-groups", tags=["agent groups"])
config_router = APIRouter(prefix="/api/v1/agent-config", tags=["agent configuration"])


class ConfigPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: dict[str, Any]


class ActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(min_length=1, max_length=64)
    parameters: dict[str, Any] = Field(default_factory=dict)
    alert_id: str | None = Field(default=None, max_length=128)


class TaskAckStatus(str, Enum):
    acknowledged = "acknowledged"
    completed = "completed"
    failed = "failed"


class TaskAck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: TaskAckStatus
    result_message: str | None = Field(default=None, max_length=4000)


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str | None = Field(default=None, min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=128)
    architecture: str | None = Field(default=None, max_length=64)
    groups: list[str] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)
    notes: str | None = None
    issue_key: bool = True


class AgentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=128)
    architecture: str | None = Field(default=None, max_length=64)
    groups: list[str] | None = None
    labels: dict[str, str] | None = None
    is_active: bool | None = None
    notes: str | None = None


class AgentHeartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    agent_version: str | None = Field(default=None, max_length=128)
    architecture: str | None = Field(default=None, max_length=64)


async def admin_rate_limited(request: Request, principal: ApiKeyPrincipal = Depends(require_admin)) -> ApiKeyPrincipal:
    return await enforce_ingest_rate_limit(request, principal)


async def agent_scoped_rate_limited(request: Request, agent_id: str, principal: ApiKeyPrincipal = Depends(authenticate)) -> ApiKeyPrincipal:
    if principal.agent_id != agent_id:
        raise HTTPException(status_code=403, detail="Agent key cannot access another agent's resources")
    if principal.principal_type != "collector":
        raise HTTPException(status_code=403, detail="A collector agent credential is required")
    return await enforce_ingest_rate_limit(request, principal)


async def agent_config_rate_limited(request: Request, agent_id: str) -> ApiKeyPrincipal:
    # Config fetch distinguishes a valid agent credential on a deactivated
    # identity (403) from an invalid/revoked credential (401).
    key = request.headers.get("x-api-key")
    authorization = request.headers.get("authorization", "")
    if not key and authorization.lower().startswith("bearer "):
        key = authorization[7:].strip()
    if not key:
        raise HTTPException(status_code=401, detail="API key required", headers={"WWW-Authenticate": "Bearer"})
    async with SessionLocal() as session:
        row = await session.get(ApiKeyRow, hash_api_key(key))
        if row is None or not row.is_active:
            raise HTTPException(status_code=401, detail="Invalid or inactive API key", headers={"WWW-Authenticate": "Bearer"})
        principal = ApiKeyPrincipal(agent_id=row.agent_id, source_name=row.source_name, is_admin=row.is_admin, key_hash=hash_api_key(key))
        if principal.agent_id != agent_id:
            raise HTTPException(status_code=403, detail="Agent key cannot access another agent's resources")
        if (getattr(row, "principal_type", "analyst") or "analyst") != "collector":
            raise HTTPException(status_code=403, detail="A collector agent credential is required")
        agent = await session.get(AgentRow, agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        if not agent.is_active:
            raise HTTPException(status_code=403, detail="Agent is inactive")
    return await enforce_ingest_rate_limit(request, principal)


def _as_utc(value: datetime | str) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def derive_status(agent: AgentRow, *, now: datetime | None = None, timeout_seconds: int | None = None, last_seen: datetime | None = None) -> str:
    if not agent.is_active:
        return "inactive"
    seen = last_seen if last_seen is not None else agent.last_seen
    if seen is None:
        return "never_connected"
    timeout = timeout_seconds if timeout_seconds is not None else int(os.getenv("AGENT_HEARTBEAT_TIMEOUT_SECONDS", "300"))
    current = now or datetime.now(timezone.utc)
    return "active" if (current - _as_utc(seen)).total_seconds() <= timeout else "disconnected"


def _decoded(value: str, fallback: Any) -> Any:
    try:
        return json.loads(value or "")
    except (TypeError, json.JSONDecodeError):
        return fallback


async def _active_counts(session, agent_ids: list[str]) -> dict[str, int]:
    if not agent_ids:
        return {}
    rows = (await session.execute(select(ApiKeyRow.agent_id, func.count(ApiKeyRow.key_hash)).where(ApiKeyRow.agent_id.in_(agent_ids), ApiKeyRow.is_active.is_(True)).group_by(ApiKeyRow.agent_id))).all()
    return {agent_id: count for agent_id, count in rows}


def _agent_payload(agent: AgentRow, active_key_count: int, heartbeat: dict[str, Any] | None = None) -> dict[str, Any]:
    heartbeat = heartbeat or {}
    db_seen = _as_utc(agent.last_seen) if agent.last_seen else None
    redis_seen = _as_utc(heartbeat["last_seen"]) if heartbeat.get("last_seen") else None
    last_seen = max((value for value in (db_seen, redis_seen) if value is not None), default=None)
    def inventory(field: str):
        value = heartbeat.get(field)
        return value if value not in (None, "") else getattr(agent, field)
    return {
        "agent_id": agent.agent_id,
        "name": agent.name,
        "hostname": inventory("hostname"),
        "os": inventory("os"),
        "os_version": inventory("os_version"),
        "agent_version": inventory("agent_version"),
        "architecture": inventory("architecture"),
        "groups": _decoded(agent.groups, []),
        "labels": _decoded(agent.labels, {}),
        "first_seen": agent.first_seen,
        "last_seen": last_seen,
        "is_active": agent.is_active,
        "created_at": agent.created_at,
        "updated_at": agent.updated_at,
        "enrollment_method": agent.enrollment_method,
        "notes": agent.notes,
        "status": derive_status(agent, last_seen=last_seen),
        "active_key_count": active_key_count,
    }


@router.post("")
async def create_agent(body: AgentCreate, request: Request, _: ApiKeyPrincipal = Depends(admin_rate_limited)) -> dict[str, Any]:
    agent_id = body.agent_id.strip() if body.agent_id else str(uuid.uuid4())
    if not agent_id:
        agent_id = str(uuid.uuid4())
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="name cannot be blank")
    try:
        agent, raw_key = await create_agent_record(agent_id=agent_id, name=name, hostname=body.hostname, os_name=body.os, os_version=body.os_version, agent_version=body.agent_version, architecture=body.architecture, groups=body.groups, labels=body.labels, notes=body.notes, enrollment_method="api", issue_key=body.issue_key)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail=f"Agent {agent_id!r} already exists") from exc
    payload = _agent_payload(agent, 1 if raw_key else 0)
    payload["api_key"] = raw_key
    if raw_key:
        async with SessionLocal() as session:
            key_row = await session.get(ApiKeyRow, hash_api_key(raw_key))
        payload["api_key_metadata"] = {"id": key_row.key_id, "source_name": key_row.source_name, "is_active": key_row.is_active, "created_at": key_row.created_at}
    return payload


@router.patch("/{agent_id}")
async def patch_agent(agent_id: str, body: AgentPatch, _: ApiKeyPrincipal = Depends(require_agent_write)) -> dict[str, Any]:
    values = body.model_dump(exclude_unset=True)
    for field in ("name", "groups", "labels", "is_active"):
        if field in values and values[field] is None:
            raise HTTPException(status_code=422, detail=f"{field} cannot be null")
    if "name" in values:
        values["name"] = values["name"].strip()
        if not values["name"]:
            raise HTTPException(status_code=422, detail="name cannot be blank")
    row = await update_agent_record(agent_id, values)
    if row is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    async with SessionLocal() as session:
        count = await session.scalar(select(func.count(ApiKeyRow.key_hash)).where(ApiKeyRow.agent_id == agent_id, ApiKeyRow.is_active.is_(True)))
    return _agent_payload(row, int(count or 0))


@router.delete("/{agent_id}")
async def delete_agent(agent_id: str, _: ApiKeyPrincipal = Depends(require_admin)) -> dict[str, Any]:
    row = await remove_agent_record(agent_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    return {"status": "removed", "agent_id": agent_id, "historical_data_retained": True}


@router.post("/{agent_id}/keys/rotate")
async def rotate_agent_key(agent_id: str, _: ApiKeyPrincipal = Depends(require_admin)) -> dict[str, Any]:
    try:
        raw_key = await rotate_api_key(agent_id)
    except ValueError as exc:
        raise HTTPException(status_code=409 if "inactive" in str(exc) else 404, detail=str(exc)) from exc
    async with SessionLocal() as session:
        row = await session.get(ApiKeyRow, hash_api_key(raw_key))
    return {"agent_id": agent_id, "api_key": raw_key, "key": {"id": row.key_id, "source_name": row.source_name, "is_active": row.is_active, "is_admin": row.is_admin, "created_at": row.created_at}}


@router.post("/{agent_id}/heartbeat")
async def agent_heartbeat(agent_id: str, request: Request, body: AgentHeartbeat | None = None, _: ApiKeyPrincipal = Depends(agent_scoped_rate_limited)) -> dict[str, Any]:
    inventory = body.model_dump(exclude_unset=True) if body else {}
    seen_at = datetime.now(timezone.utc)
    await enqueue_heartbeat(request.app.state.redis, agent_id, inventory, seen_at=seen_at)
    row = await touch_agent_record(agent_id, inventory, seen_at=seen_at)
    if row is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    client = getattr(request.app.state, "redis", None)
    if client is not None:
        await client.delete(f"agent:disconnected_alerted:{agent_id}")
    return {"status": "ok", "agent_id": agent_id, "first_seen": row.first_seen, "last_seen": row.last_seen}


@router.get("")
async def list_agents(
    request: Request,
    status: str | None = None,
    group: str | None = None,
    q: str | None = Query(default=None, max_length=255),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    sort_by: Literal["last_seen", "name", "created_at", "status"] = "last_seen",
    sort_dir: Literal["asc", "desc"] = "desc",
    _: ApiKeyPrincipal = Depends(require_agent_read),
) -> Any:
    paginated = any(key in request.query_params for key in ("limit", "offset", "sort_by", "sort_dir"))
    async with SessionLocal() as session:
        statement = select(AgentRow)
        count_statement = select(func.count(AgentRow.agent_id))
        conditions = []
        if q:
            pattern = f"%{q}%"
            conditions.append(or_(AgentRow.agent_id.ilike(pattern), AgentRow.name.ilike(pattern), AgentRow.hostname.ilike(pattern)))
        if group:
            escaped = group.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            conditions.append(AgentRow.groups.like(f'%"{escaped}"%', escape="\\"))
        if conditions:
            statement = statement.where(*conditions)
            count_statement = count_statement.where(*conditions)

        if status:
            rows = list((await session.scalars(statement.order_by(AgentRow.agent_id))).all())
            counts = await _active_counts(session, [row.agent_id for row in rows])
            overrides = await get_heartbeat_overrides(getattr(request.app.state, "redis", None), [row.agent_id for row in rows])
            result = [_agent_payload(row, counts.get(row.agent_id, 0), overrides.get(row.agent_id)) for row in rows]
            result = [item for item in result if item["status"] == status]
            if sort_by == "status":
                result.sort(key=lambda item: (item["status"], item["name"].casefold(), item["agent_id"]), reverse=sort_dir == "desc")
            else:
                result.sort(key=lambda item: (item[sort_by] is None, item[sort_by] or "", item["agent_id"]), reverse=sort_dir == "desc")
            total = len(result)
            if paginated:
                result = result[offset:offset + limit]
        else:
            total = int(await session.scalar(count_statement) or 0)
            columns = {"last_seen": AgentRow.last_seen, "name": AgentRow.name, "created_at": AgentRow.created_at}
            if sort_by == "status":
                # Status depends on the Redis overlay, so calculate it for the
                # filtered fleet before applying the requested page.
                rows = list((await session.scalars(statement.order_by(AgentRow.agent_id))).all())
                counts = await _active_counts(session, [row.agent_id for row in rows])
                overrides = await get_heartbeat_overrides(getattr(request.app.state, "redis", None), [row.agent_id for row in rows])
                result = [_agent_payload(row, counts.get(row.agent_id, 0), overrides.get(row.agent_id)) for row in rows]
                result.sort(key=lambda item: (item["status"], item["name"].casefold(), item["agent_id"]), reverse=sort_dir == "desc")
                if paginated:
                    result = result[offset:offset + limit]
            else:
                column = columns[sort_by]
                ordering = desc(column) if sort_dir == "desc" else asc(column)
                statement = statement.order_by(ordering, AgentRow.agent_id)
                if paginated:
                    statement = statement.offset(offset).limit(limit)
                rows = list((await session.scalars(statement)).all())
                counts = await _active_counts(session, [row.agent_id for row in rows])
                overrides = await get_heartbeat_overrides(getattr(request.app.state, "redis", None), [row.agent_id for row in rows])
                result = [_agent_payload(row, counts.get(row.agent_id, 0), overrides.get(row.agent_id)) for row in rows]
    if paginated:
        return {"items": result, "total": total, "limit": limit, "offset": offset}
    return result


@router.get("/stale")
async def stale_agents(request: Request, minutes: int | None = Query(default=None, ge=1, le=525600), _: ApiKeyPrincipal = Depends(require_agent_read)) -> list[dict[str, Any]]:
    threshold = minutes if minutes is not None else max(1, int(os.getenv("AGENT_HEARTBEAT_TIMEOUT_SECONDS", "300")) // 60)
    cutoff = datetime.now(timezone.utc).timestamp() - threshold * 60
    async with SessionLocal() as session:
        rows = list((await session.scalars(select(AgentRow).where(AgentRow.is_active.is_(True)).order_by(AgentRow.last_seen))).all())
        counts = await _active_counts(session, [row.agent_id for row in rows])
    overrides = await get_heartbeat_overrides(getattr(request.app.state, "redis", None), [row.agent_id for row in rows])
    payloads = [_agent_payload(row, counts.get(row.agent_id, 0), overrides.get(row.agent_id)) for row in rows]
    return [item for item in payloads if item["last_seen"] is not None and _as_utc(item["last_seen"]).timestamp() < cutoff]


@router.get("/{agent_id}")
async def get_agent(agent_id: str, request: Request, _: ApiKeyPrincipal = Depends(require_agent_read)) -> dict[str, Any]:
    async with SessionLocal() as session:
        agent = await session.get(AgentRow, agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        counts = await _active_counts(session, [agent_id])
        overrides = await get_heartbeat_overrides(getattr(request.app.state, "redis", None), [agent_id])
        payload = _agent_payload(agent, counts.get(agent_id, 0), overrides.get(agent_id))
        key_rows = list((await session.scalars(select(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id).order_by(ApiKeyRow.created_at.desc()).limit(100))).all())
        if agent.hostname:
            alerts = list((await session.scalars(select(AlertRow).where(AlertRow.host_name == agent.hostname).order_by(AlertRow.timestamp.desc()).limit(25))).all())
        else:
            alerts = []
    events = await search_events(agent_id=agent_id, limit=25)
    if not events and agent.hostname:
        events = await search_events(host_name=agent.hostname, limit=25)
    payload["keys"] = [{"id": row.key_id, "source_name": row.source_name, "is_active": row.is_active, "is_admin": row.is_admin, "created_at": row.created_at} for row in key_rows]
    payload["recent_events"] = events
    payload["recent_alerts"] = [{"alert_id": row.alert_id, "timestamp": row.timestamp, "rule_id": row.rule_id, "rule_name": row.rule_name, "severity": row.severity, "mitre_tactic": row.mitre_tactic, "host_name": row.host_name, "source_ip": row.source_ip} for row in alerts]
    return payload


async def _save_config(scope_type: str, scope_id: str, config: dict[str, Any], principal: ApiKeyPrincipal) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        async with session.begin():
            row = await session.scalar(select(AgentConfigRow).where(
                AgentConfigRow.scope_type == scope_type, AgentConfigRow.scope_id == scope_id
            ))
            if row is None:
                row = AgentConfigRow(scope_type=scope_type, scope_id=scope_id, config_json=json.dumps(config, sort_keys=True, separators=(",", ":")), version=1, updated_at=now, updated_by=principal.agent_id)
                session.add(row)
            else:
                row.config_json = json.dumps(config, sort_keys=True, separators=(",", ":"))
                row.version += 1
                row.updated_at = now
                row.updated_by = principal.agent_id
        await session.refresh(row)
    return {"scope_type": row.scope_type, "scope_id": row.scope_id, "config": json.loads(row.config_json), "version": row.version, "updated_at": row.updated_at, "updated_by": row.updated_by}


async def _get_config_policy(scope_type: str, scope_id: str) -> dict[str, Any]:
    async with SessionLocal() as session:
        row = await session.scalar(select(AgentConfigRow).where(
            AgentConfigRow.scope_type == scope_type, AgentConfigRow.scope_id == scope_id
        ))
    if row is None:
        raise HTTPException(status_code=404, detail="Configuration policy not found")
    return {"scope_type": row.scope_type, "scope_id": row.scope_id, "config": json.loads(row.config_json or "{}"), "version": row.version, "updated_at": row.updated_at, "updated_by": row.updated_by}


def _deep_merge(target: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    result = dict(target)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


async def _effective_agent_config(agent_id: str, *, require_active: bool) -> dict[str, Any]:
    async with SessionLocal() as session:
        agent = await session.get(AgentRow, agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        if require_active and not agent.is_active:
            raise HTTPException(status_code=403, detail="Agent is inactive")
        group_names = sorted(set(_decoded(agent.groups, [])))
        scopes = [("global", "default"), *(('group', name) for name in group_names), ("agent", agent_id)]
        policies = list((await session.scalars(select(AgentConfigRow).where(or_(
            (AgentConfigRow.scope_type == "global") & (AgentConfigRow.scope_id == "default"),
            (AgentConfigRow.scope_type == "group") & AgentConfigRow.scope_id.in_(group_names or ["__no_group__"]),
            (AgentConfigRow.scope_type == "agent") & (AgentConfigRow.scope_id == agent_id),
        )))).all())
    policy_by_scope = {(row.scope_type, row.scope_id): row for row in policies}
    effective: dict[str, Any] = {}
    versions: list[dict[str, Any]] = []
    for scope in scopes:
        row = policy_by_scope.get(scope)
        if row is not None:
            effective = _deep_merge(effective, _decoded(row.config_json, {}))
            versions.append({"scope_type": row.scope_type, "scope_id": row.scope_id, "version": row.version})
    canonical = json.dumps({"agent_id": agent_id, "policies": versions, "config": effective}, sort_keys=True, separators=(",", ":"))
    etag = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {"agent_id": agent_id, "version": etag[:16], "config_version": etag, "etag": etag, "config": effective}


@router.get("/{agent_id}/config")
async def get_agent_config(agent_id: str, _: ApiKeyPrincipal = Depends(agent_config_rate_limited)) -> dict[str, Any]:
    return await _effective_agent_config(agent_id, require_active=True)


@router.get("/{agent_id}/config/admin")
async def get_agent_config_admin(agent_id: str, _: ApiKeyPrincipal = Depends(require_agent_read)) -> dict[str, Any]:
    # Read-only admin console view; agent-facing fetch remains strictly self-scoped.
    return await _effective_agent_config(agent_id, require_active=False)


@router.put("/{agent_id}/config")
async def put_agent_config(agent_id: str, body: ConfigPolicy, principal: ApiKeyPrincipal = Depends(require_agent_write)) -> dict[str, Any]:
    async with SessionLocal() as session:
        if await session.get(AgentRow, agent_id) is None:
            raise HTTPException(status_code=404, detail="Agent not found")
    return await _save_config("agent", agent_id, body.config, principal)


@group_router.get("/{group}/config")
async def get_group_config(group: str, _: ApiKeyPrincipal = Depends(require_agent_read)) -> dict[str, Any]:
    return await _get_config_policy("group", group)


@group_router.put("/{group}/config")
async def put_group_config(group: str, body: ConfigPolicy, principal: ApiKeyPrincipal = Depends(require_agent_write)) -> dict[str, Any]:
    return await _save_config("group", group, body.config, principal)


@config_router.put("/global")
async def put_global_agent_config(body: ConfigPolicy, principal: ApiKeyPrincipal = Depends(require_agent_write)) -> dict[str, Any]:
    return await _save_config("global", "default", body.config, principal)


@config_router.get("/global")
async def get_global_agent_config(_: ApiKeyPrincipal = Depends(require_agent_read)) -> dict[str, Any]:
    return await _get_config_policy("global", "default")


@router.post("/{agent_id}/actions", status_code=201)
async def create_agent_action(agent_id: str, body: ActionRequest, request: Request, _: ApiKeyPrincipal = Depends(require_agent_write)) -> dict[str, Any]:
    row = await dispatch_task(request.app.state.redis, agent_id=agent_id, action=body.action, parameters=body.parameters, alert_id=body.alert_id)
    return task_payload(row)


@router.get("/{agent_id}/actions")
async def list_agent_actions(agent_id: str, limit: int = Query(default=100, ge=1, le=1000), _: ApiKeyPrincipal = Depends(require_agent_read)) -> list[dict[str, Any]]:
    async with SessionLocal() as session:
        rows = list((await session.scalars(select(AgentTaskRow).where(AgentTaskRow.agent_id == agent_id).order_by(AgentTaskRow.created_at.desc()).limit(limit))).all())
        return [task_payload(row) for row in rows]


@router.get("/{agent_id}/actions/pending")
async def get_pending_agent_actions(agent_id: str, request: Request, _: ApiKeyPrincipal = Depends(agent_scoped_rate_limited)) -> list[dict[str, Any]]:
    rows = await pending_tasks(request.app.state.redis, agent_id)
    return [task_payload(row) for row in rows]


@router.post("/{agent_id}/actions/{task_id}/ack")
async def acknowledge_agent_action(agent_id: str, task_id: str, body: TaskAck, _: ApiKeyPrincipal = Depends(agent_scoped_rate_limited)) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    async with SessionLocal() as session:
        row = await session.scalar(select(AgentTaskRow).where(AgentTaskRow.task_id == task_id, AgentTaskRow.agent_id == agent_id))
        if row is None:
            raise HTTPException(status_code=404, detail="Agent task not found")
        if row.status in {"completed", "failed", "expired"}:
            raise HTTPException(status_code=409, detail="Task is already in a terminal state")
        if body.status == TaskAckStatus.acknowledged:
            row.status = "acknowledged"
            row.acknowledged_at = row.acknowledged_at or now
        else:
            row.status = body.status.value
            row.acknowledged_at = row.acknowledged_at or now
            row.completed_at = now
        row.result_message = body.result_message
        await session.commit()
        await session.refresh(row)
        return task_payload(row)
