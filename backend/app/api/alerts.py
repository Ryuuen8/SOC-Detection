from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.alerts.store import AlertRow, AlertSuppressionRow, SessionLocal, _alert_model
from app.core.security import ApiKeyPrincipal, require_scope, require_soc_read

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])
TRIAGE = {"new", "investigating", "true_positive", "false_positive", "closed"}


class TriageUpdate(BaseModel):
    triage_status: Literal["new", "investigating", "true_positive", "false_positive", "closed"] | None = None
    assigned_to: str | None = Field(default=None, max_length=128)
    note: str | None = Field(default=None, max_length=10000)


class BulkTriage(BaseModel):
    alert_ids: list[str] = Field(min_length=1, max_length=500)
    triage_status: Literal["false_positive", "closed"]


class SuppressionCreate(BaseModel):
    rule_id: str = Field(min_length=1, max_length=64)
    source_ip: str | None = Field(default=None, max_length=64)
    host_name: str | None = Field(default=None, max_length=255)
    reason: str = Field(min_length=1, max_length=2000)
    expires_at: datetime | None = None


@router.patch("/{alert_id}/triage")
async def update_triage(alert_id: str, body: TriageUpdate, principal: ApiKeyPrincipal = Depends(require_scope("soc:write"))):
    async with SessionLocal() as session:
        row = await session.get(AlertRow, alert_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        if body.triage_status:
            row.triage_status = body.triage_status
            if body.triage_status == "investigating" and body.assigned_to is None and not row.assigned_to:
                row.assigned_to = principal.username or principal.source_name
        if body.assigned_to is not None:
            row.assigned_to = body.assigned_to or None
        if body.note and body.note.strip():
            notes = json.loads(row.triage_notes or "[]")
            notes.append({"author": principal.username or principal.source_name, "timestamp": datetime.now(timezone.utc).isoformat(), "note": body.note.strip()})
            row.triage_notes = json.dumps(notes)
        row.updated_at = datetime.now(timezone.utc)
        await session.commit()
        await session.refresh(row)
        return _alert_model(row)


@router.post("/bulk-triage")
async def bulk_triage(body: BulkTriage, _: ApiKeyPrincipal = Depends(require_scope("soc:write"))):
    async with SessionLocal() as session:
        rows = list((await session.scalars(select(AlertRow).where(AlertRow.alert_id.in_(set(body.alert_ids))))).all())
        now = datetime.now(timezone.utc)
        for row in rows:
            row.triage_status = body.triage_status
            row.updated_at = now
        await session.commit()
        return {"updated": len(rows), "alert_ids": [row.alert_id for row in rows], "triage_status": body.triage_status}


@router.get("/suppressions")
async def list_suppressions(_: ApiKeyPrincipal = Depends(require_soc_read)):
    async with SessionLocal() as session:
        rows = (await session.scalars(select(AlertSuppressionRow).order_by(AlertSuppressionRow.created_at.desc()))).all()
        return [{"suppression_id": row.suppression_id, "rule_id": row.rule_id, "source_ip": row.source_ip, "host_name": row.host_name, "reason": row.reason, "created_by": row.created_by, "created_at": row.created_at, "expires_at": row.expires_at} for row in rows]


@router.post("/suppressions", status_code=201)
async def create_suppression(body: SuppressionCreate, principal: ApiKeyPrincipal = Depends(require_scope("soc:admin"))):
    if body.expires_at and body.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="expires_at must be in the future")
    async with SessionLocal() as session:
        row = AlertSuppressionRow(rule_id=body.rule_id, source_ip=body.source_ip, host_name=body.host_name, reason=body.reason.strip(), created_by=principal.username or principal.source_name, expires_at=body.expires_at)
        session.add(row)
        await session.commit()
        await session.refresh(row)
        return {"suppression_id": row.suppression_id, "rule_id": row.rule_id, "source_ip": row.source_ip, "host_name": row.host_name, "reason": row.reason, "created_by": row.created_by, "created_at": row.created_at, "expires_at": row.expires_at}


@router.delete("/suppressions/{suppression_id}", status_code=204)
async def delete_suppression(suppression_id: str, _: ApiKeyPrincipal = Depends(require_scope("soc:admin"))):
    async with SessionLocal() as session:
        row = await session.get(AlertSuppressionRow, suppression_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Suppression rule not found")
        await session.delete(row)
        await session.commit()
