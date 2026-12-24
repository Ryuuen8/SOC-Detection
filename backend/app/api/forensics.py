from __future__ import annotations

import json
from datetime import timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import or_, select

from app.alerts.store import AlertRow, NormalizedEventRow, SessionLocal, _alert_model
from app.core.security import ApiKeyPrincipal, require_soc_read
from app.enrichment.ip_tracker import classify_and_enrich_ip
from app.schemas.events import SecurityEvent

router = APIRouter(prefix="/api/v1/forensics", tags=["forensics"])


def _utc(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


@router.get("/alerts/{alert_id}/context")
async def alert_context(alert_id: str, request: Request, window_minutes: int = Query(5, ge=1, le=60), _: ApiKeyPrincipal = Depends(require_soc_read)) -> dict[str, Any]:
    return await build_alert_context(alert_id, request.app.state.redis, window_minutes)


async def build_alert_context(alert_id: str, redis_client: Any, window_minutes: int = 5) -> dict[str, Any]:
    async with SessionLocal() as session:
        alert = await session.get(AlertRow, alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        center = _utc(alert.timestamp)
        start, end = center - timedelta(minutes=window_minutes), center + timedelta(minutes=window_minutes)
        event_filter = [NormalizedEventRow.timestamp >= start, NormalizedEventRow.timestamp <= end]
        alert_filter = [AlertRow.timestamp >= start, AlertRow.timestamp <= end]
        if alert.host_name:
            event_filter.append(NormalizedEventRow.host_name == alert.host_name)
            alert_filter.append(AlertRow.host_name == alert.host_name)
        if alert.source_ip:
            event_filter.append(NormalizedEventRow.source_ip == alert.source_ip)
            alert_filter.append(AlertRow.source_ip == alert.source_ip)
        events = list((await session.scalars(select(NormalizedEventRow).where(*event_filter).order_by(NormalizedEventRow.timestamp))).all())
        siblings = list((await session.scalars(select(AlertRow).where(*alert_filter).order_by(AlertRow.timestamp))).all())
    timeline = [{"kind": "event", "timestamp": _utc(e.timestamp).isoformat(), "event": SecurityEvent.model_validate_json(e.event_payload).model_dump(mode="json", by_alias=True)} for e in events]
    timeline.extend({"kind": "alert", "timestamp": _utc(a.timestamp).isoformat(), "alert": _alert_model(a).model_dump(mode="json")} for a in siblings)
    timeline.sort(key=lambda item: item["timestamp"])
    tree: dict[str, dict[str, Any]] = {}
    for item in timeline:
        if item["kind"] != "event":
            continue
        ev = item["event"]
        proc = ev.get("process") or {}
        name, parent = proc.get("name") or proc.get("executable"), proc.get("parent_name")
        if not name:
            continue
        key = f"{parent or 'root'}->{name}:{proc.get('command_line') or ''}"
        tree.setdefault(key, {"parent_name": parent, "name": name, "command_line": proc.get("command_line"), "timestamp": item["timestamp"], "children": []})
    by_name = {node["name"]: node for node in tree.values()}
    roots = []
    for node in tree.values():
        parent = by_name.get(node["parent_name"])
        (parent["children"] if parent else roots).append(node)
    peer_map = {}
    for row in events:
        ev = SecurityEvent.model_validate_json(row.event_payload)
        for ip, port, direction in ((ev.source.ip, None, "source"), (ev.destination.ip, ev.destination.port, "destination")):
            if ip:
                peer_map[(ip, port)] = {"ip": ip, "port": port, "direction": direction}
    peers = []
    for (ip, _), peer in peer_map.items():
        try:
            intel = await classify_and_enrich_ip(ip, redis_client)
        except Exception:
            intel = {}
        peers.append({**peer, **{key: intel.get(key) for key in (
            "reputation", "is_ioc", "scope", "country_code", "country_name",
            "city", "asn", "asn_org", "enrichment_source",
        )}})
    return {"alert": _alert_model(alert).model_dump(mode="json"), "window": {"start": start.isoformat(), "end": end.isoformat()}, "timeline": timeline, "process_tree": roots, "network_peers": peers}


@router.get("/search")
async def forensic_search(q: str = Query(min_length=1, max_length=500), limit: int = Query(100, ge=1, le=500), _: ApiKeyPrincipal = Depends(require_soc_read)) -> dict[str, Any]:
    term = f"%{q}%"
    async with SessionLocal() as session:
        alert_fields = [AlertRow.source_ip, AlertRow.host_name, AlertRow.user_name, AlertRow.detected_tool, AlertRow.description, AlertRow.rule_name]
        alerts = list((await session.scalars(select(AlertRow).where(or_(*(field.ilike(term) for field in alert_fields))).order_by(AlertRow.timestamp.desc()).limit(limit))).all())
        event_fields = [NormalizedEventRow.source_ip, NormalizedEventRow.destination_ip, NormalizedEventRow.host_name, NormalizedEventRow.user_name, NormalizedEventRow.process_command_line, NormalizedEventRow.http_path, NormalizedEventRow.raw_log, NormalizedEventRow.event_payload]
        events = list((await session.scalars(select(NormalizedEventRow).where(or_(*(field.ilike(term) for field in event_fields))).order_by(NormalizedEventRow.timestamp.desc()).limit(limit))).all())
    timestamps = [_utc(x.timestamp) for x in alerts] + [_utc(x.timestamp) for x in events]
    hosts = sorted({x.host_name for x in alerts if x.host_name} | {x.host_name for x in events if x.host_name})
    return {"query": q, "alerts": [_alert_model(x).model_dump(mode="json") for x in alerts], "events": [SecurityEvent.model_validate_json(x.event_payload).model_dump(mode="json", by_alias=True) for x in events], "hosts": hosts, "first_seen": min(timestamps).isoformat() if timestamps else None, "last_seen": max(timestamps).isoformat() if timestamps else None}
