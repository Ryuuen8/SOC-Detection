from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from app.alerts.store import AlertRow, NormalizedEventRow, SessionLocal
from app.core.security import ApiKeyPrincipal, require_soc_admin, require_soc_read
from app.enrichment.ioc_feeds import add_ioc, delete_ioc, list_iocs
from app.enrichment.ip_tracker import classify_and_enrich_ip

router = APIRouter(prefix="/api/v1/intel", tags=["threat intelligence"])


class IocCreate(BaseModel):
    ip: str
    feed: str = Field(min_length=1, max_length=128)
    threat_type: str = Field(min_length=1, max_length=128)
    malware_family: str | None = Field(default=None, max_length=128)
    confidence: int | None = Field(default=None, ge=0, le=100)
    tags: list[str] = Field(default_factory=list)


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid IPv4 or IPv6 address") from exc


@router.get("/ip/{ip}")
async def get_ip_intel(ip: str, request: Request, _: ApiKeyPrincipal = Depends(require_soc_read)) -> dict[str, Any]:
    normalized = _ip(ip)
    redis_client = request.app.state.redis
    result = await classify_and_enrich_ip(normalized, redis_client)
    async with SessionLocal() as session:
        source_or_dest = or_(NormalizedEventRow.source_ip == normalized, NormalizedEventRow.destination_ip == normalized)
        event_count = int(await session.scalar(select(func.count()).select_from(NormalizedEventRow).where(source_or_dest)) or 0)
        event_first = await session.scalar(select(func.min(NormalizedEventRow.timestamp)).where(source_or_dest))
        event_last = await session.scalar(select(func.max(NormalizedEventRow.timestamp)).where(source_or_dest))
        hosts = list((await session.scalars(select(NormalizedEventRow.host_name).where(source_or_dest, NormalizedEventRow.host_name.is_not(None)).distinct())).all())
        alert_count = int(await session.scalar(select(func.count()).select_from(AlertRow).where(AlertRow.source_ip == normalized)) or 0)
        alert_first = await session.scalar(select(func.min(AlertRow.timestamp)).where(AlertRow.source_ip == normalized))
        alert_last = await session.scalar(select(func.max(AlertRow.timestamp)).where(AlertRow.source_ip == normalized))
        alert_hosts = list((await session.scalars(select(AlertRow.host_name).where(AlertRow.source_ip == normalized, AlertRow.host_name.is_not(None)).distinct())).all())
    timestamps = [value for value in (event_first, alert_first) if value is not None]
    last_values = [value for value in (event_last, alert_last) if value is not None]
    result.update({
        "alert_count": alert_count,
        "event_count": event_count,
        "first_seen": min(timestamps).isoformat() if timestamps else None,
        "last_seen": max(last_values).isoformat() if last_values else None,
        "associated_hosts": sorted(set(hosts + alert_hosts)),
    })
    return result


@router.get("/iocs")
async def get_iocs(request: Request, search: str = Query(default="", max_length=200), limit: int = Query(default=100, ge=1, le=1000), offset: int = Query(default=0, ge=0), _: ApiKeyPrincipal = Depends(require_soc_read)) -> dict[str, Any]:
    return await list_iocs(request.app.state.redis, search=search, limit=limit, offset=offset)


@router.post("/iocs", status_code=status.HTTP_201_CREATED)
async def create_ioc(body: IocCreate, request: Request, _: ApiKeyPrincipal = Depends(require_soc_admin)) -> dict[str, Any]:
    normalized = _ip(body.ip)
    return await add_ioc(request.app.state.redis, normalized, feed=body.feed, threat_type=body.threat_type,
                         malware_family=body.malware_family, confidence=body.confidence, tags=body.tags)


@router.delete("/iocs/{ip}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_ioc(ip: str, request: Request, _: ApiKeyPrincipal = Depends(require_soc_admin)) -> None:
    normalized = _ip(ip)
    if not await delete_ioc(request.app.state.redis, normalized):
        raise HTTPException(status_code=404, detail="IOC not found")
