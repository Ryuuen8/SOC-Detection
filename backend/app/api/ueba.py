from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.core.security import ApiKeyPrincipal, require_soc_admin, require_soc_read
from app.ueba.baseline import entity_profile, reset_entity, top_risk_entities

router = APIRouter(prefix="/api/v1/ueba", tags=["UEBA"])


@router.get("/entities/top-risk")
async def get_top_risk_entities(
    request: Request,
    limit: int = Query(default=10, ge=1, le=100),
    _: ApiKeyPrincipal = Depends(require_soc_read),
):
    return await top_risk_entities(request.app.state.redis, limit)


@router.get("/entities/{entity_type}/{entity_id}")
async def get_entity_profile(
    entity_type: str,
    entity_id: str,
    request: Request,
    _: ApiKeyPrincipal = Depends(require_soc_read),
):
    if entity_type not in {"user", "host"}:
        raise HTTPException(status_code=404, detail="UEBA entity type must be 'user' or 'host'")
    return await entity_profile(request.app.state.redis, entity_type, entity_id)


@router.post("/entities/{entity_type}/{entity_id}/reset")
async def reset_entity_profile(
    entity_type: str,
    entity_id: str,
    request: Request,
    _: ApiKeyPrincipal = Depends(require_soc_admin),
):
    if entity_type not in {"user", "host"}:
        raise HTTPException(status_code=404, detail="UEBA entity type must be 'user' or 'host'")
    await reset_entity(request.app.state.redis, entity_type, entity_id)
    return {"status": "reset", "entity_type": entity_type, "entity_id": entity_id}
