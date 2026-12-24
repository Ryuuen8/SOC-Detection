from __future__ import annotations

import ipaddress
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml
from fastapi import HTTPException
from sqlalchemy import select

from app.alerts.store import AgentRow, AlertRow, PlaybookRunRow, SessionLocal, _alert_model
from app.engine.active_response import dispatch_task
from app.enrichment.ip_tracker import classify_and_enrich_ip
from app.schemas.events import Alert
from app.soar.notifications import send_webhook

logger = logging.getLogger("siem.soar")
PLAYBOOKS_DIR = Path(os.getenv("SOAR_PLAYBOOKS_DIR", Path(__file__).parent / "playbooks"))
ALLOWED_STEPS = {
    "enrich_ip", "collect_diagnostics", "request_approval", "block_ip",
    "isolate_host", "notify_webhook", "update_triage",
}
CONTAINMENT_ACTIONS = {"block_ip", "isolate_host"}


def _enabled(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def effective_mode(playbook: dict[str, Any]) -> str:
    if _enabled(os.getenv("SOAR_AUTO_EXECUTE")):
        return "auto"
    configured = playbook.get("mode", "dry_run")
    if configured == "auto":
        return "approval" if any(step.get("action") in CONTAINMENT_ACTIONS for step in playbook["steps"]) else "dry_run"
    return configured


def load_playbooks() -> list[dict[str, Any]]:
    playbooks: list[dict[str, Any]] = []
    seen: set[str] = set()
    paths = sorted((*PLAYBOOKS_DIR.glob("*.yml"), *PLAYBOOKS_DIR.glob("*.yaml")))
    for path in paths:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError(f"{path.name}: playbook must be a YAML object")
        playbook_id = value.get("id")
        steps = value.get("steps")
        if not isinstance(playbook_id, str) or not playbook_id or playbook_id in seen:
            raise ValueError(f"{path.name}: playbook id must be unique and non-empty")
        if not isinstance(value.get("name"), str) or not isinstance(steps, list):
            raise ValueError(f"{path.name}: playbook requires a name and a steps list")
        if value.get("mode", "dry_run") not in {"approval", "dry_run", "auto"}:
            raise ValueError(f"{path.name}: mode must be approval, dry_run, or auto")
        for index, step in enumerate(steps):
            if not isinstance(step, dict) or not isinstance(step.get("id"), str) or step.get("action") not in ALLOWED_STEPS:
                raise ValueError(f"{path.name}: step {index} has an invalid id or action")
        if not isinstance(value.get("trigger"), dict):
            raise ValueError(f"{path.name}: playbook requires a trigger object")
        seen.add(playbook_id)
        playbooks.append(value)
    if not playbooks:
        raise ValueError(f"No YAML playbooks found in {PLAYBOOKS_DIR}")
    return playbooks


def get_playbook(playbook_id: str) -> dict[str, Any] | None:
    return next((item for item in load_playbooks() if item["id"] == playbook_id), None)


def playbook_matches(playbook: dict[str, Any], alert: Alert) -> bool:
    trigger = playbook["trigger"]
    expected_number = trigger.get("rule_number")
    try:
        actual_number = alert.rule_number if alert.rule_number is not None else int(alert.rule_id)
    except ValueError:
        actual_number = None
    if expected_number is not None and actual_number != int(expected_number):
        return False
    for path, expected in (trigger.get("fields") or {}).items():
        current: Any = alert
        for part in path.split("."):
            current = current.get(part) if isinstance(current, dict) else getattr(current, part, None)
        if current != expected:
            return False
    return True


def run_payload(row: PlaybookRunRow) -> dict[str, Any]:
    return {
        "run_id": row.run_id,
        "playbook_id": row.playbook_id,
        "playbook_name": row.playbook_name,
        "alert_id": row.alert_id,
        "status": row.status,
        "mode": row.mode,
        "steps_log": json.loads(row.steps_log_json or "[]"),
        "triggered_by": row.triggered_by,
        "approved_by": row.approved_by,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


async def get_run(run_id: str) -> PlaybookRunRow | None:
    async with SessionLocal() as session:
        return await session.get(PlaybookRunRow, run_id)


async def list_runs(*, limit: int = 100, status: str | None = None, alert_id: str | None = None) -> list[PlaybookRunRow]:
    statement = select(PlaybookRunRow)
    if status:
        statement = statement.where(PlaybookRunRow.status == status)
    if alert_id:
        statement = statement.where(PlaybookRunRow.alert_id == alert_id)
    statement = statement.order_by(PlaybookRunRow.created_at.desc(), PlaybookRunRow.run_id).limit(limit)
    async with SessionLocal() as session:
        return list((await session.scalars(statement)).all())


async def _alert_for_id(alert_id: str) -> Alert | None:
    async with SessionLocal() as session:
        row = await session.get(AlertRow, alert_id)
        return _alert_model(row) if row else None


async def _save_run(
    run_id: str,
    *,
    status: str,
    steps: list[dict[str, Any]],
    approved_by: str | None = None,
) -> PlaybookRunRow:
    async with SessionLocal() as session:
        row = await session.get(PlaybookRunRow, run_id)
        if row is None:
            raise ValueError(f"Playbook run {run_id!r} no longer exists")
        row.status = status
        row.steps_log_json = json.dumps(steps, separators=(",", ":"), default=str)
        row.updated_at = datetime.now(timezone.utc)
        if approved_by is not None:
            row.approved_by = approved_by
        await session.commit()
        await session.refresh(row)
        return row


def _log_step(step: str, action: str, status: str, output: dict[str, Any]) -> dict[str, Any]:
    return {
        "step": step,
        "action": action,
        "status": status,
        "output": output,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _source_ip(alert: Alert, step: dict[str, Any]) -> str | None:
    field = (step.get("parameters") or {}).get("ip_field", "source_ip")
    value: Any = alert
    for part in str(field).split("."):
        value = value.get(part) if isinstance(value, dict) else getattr(value, part, None)
    return value if isinstance(value, str) and value else None


def _guarded_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified


async def _agent_for_alert(hostname: str | None) -> str | None:
    if not hostname:
        return None
    async with SessionLocal() as session:
        return await session.scalar(select(AgentRow.agent_id).where(
            AgentRow.hostname == hostname,
            AgentRow.is_active.is_(True),
        ).order_by(AgentRow.agent_id).limit(1))


async def _dispatch_for_alert(
    redis_client: Any,
    alert: Alert,
    action: str,
    step: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    agent_id = await _agent_for_alert(alert.host_name)
    if not agent_id:
        return "skipped", {"reason": "No active enrolled agent is associated with the alert host"}
    parameters: dict[str, Any] = {}
    if action == "block_ip":
        ip = _source_ip(alert, step)
        if not ip:
            return "skipped", {"reason": "The alert has no source IP to block"}
        parameters = {"ip": ip, "ttl_seconds": int((step.get("parameters") or {}).get("ttl_seconds", 3600))}
        if _enabled(os.getenv("SOAR_ALLOW_PRIVATE_IP_BLOCK")):
            parameters["allow_self_lockout"] = True
    try:
        task = await dispatch_task(
            redis_client,
            agent_id=agent_id,
            action=action,
            parameters=parameters,
            alert_id=alert.alert_id,
        )
    except HTTPException as exc:
        return "failed", {"agent_id": agent_id, "reason": exc.detail, "http_status": exc.status_code}
    return "completed", {"task_id": task.task_id, "agent_id": task.agent_id, "action": task.action}


async def _run_triage_update(alert: Alert, triggered_by: str) -> dict[str, Any]:
    ueba = alert.ueba or {}
    z_score = ueba.get("z_score", "unavailable")
    mean = ueba.get("baseline_mean", "unavailable")
    deviation = ueba.get("baseline_std", "unavailable")
    observed = ueba.get("observed_value", "unavailable")
    note = f"Automated UEBA investigation: z-score {z_score}; baseline mean {mean}, standard deviation {deviation}; observed value {observed}."
    async with SessionLocal() as session:
        row = await session.get(AlertRow, alert.alert_id)
        if row is None:
            return {"reason": "Alert not found"}
        notes = json.loads(row.triage_notes or "[]")
        notes.append({"author": triggered_by, "timestamp": datetime.now(timezone.utc).isoformat(), "note": note})
        row.triage_notes = json.dumps(notes)
        row.triage_status = "investigating"
        row.updated_at = datetime.now(timezone.utc)
        await session.commit()
    return {"triage_status": "investigating", "note": note}


async def _execute_step(
    redis_client: Any,
    alert: Alert,
    step: dict[str, Any],
    triggered_by: str,
) -> tuple[str, dict[str, Any]]:
    action = step["action"]
    if action == "enrich_ip":
        ip = _source_ip(alert, step)
        if not ip:
            return "skipped", {"reason": "The alert has no source IP to enrich"}
        return "completed", await classify_and_enrich_ip(ip, redis_client)
    if action in {"collect_diagnostics", "block_ip", "isolate_host"}:
        return await _dispatch_for_alert(redis_client, alert, action, step)
    if action == "notify_webhook":
        return "completed", await send_webhook({
            "event": "signalscope.alert",
            "alert_id": alert.alert_id,
            "rule_id": alert.rule_id,
            "rule_name": alert.rule_name,
            "severity": alert.severity,
            "source_ip": alert.source_ip,
            "host_name": alert.host_name,
        })
    if action == "update_triage":
        return "completed", await _run_triage_update(alert, triggered_by)
    raise ValueError(f"Unsupported playbook action {action!r}")


async def run_playbook(
    redis_client: Any,
    alert: Alert,
    playbook: dict[str, Any],
    *,
    triggered_by: str,
    manual: bool = False,
) -> PlaybookRunRow:
    if not manual and not playbook_matches(playbook, alert):
        raise ValueError("Alert does not satisfy this playbook's trigger")
    if triggered_by == "auto-engine":
        existing = await _find_automatic_run(playbook["id"], alert.alert_id)
        if existing:
            return existing
    mode = effective_mode(playbook)
    run_id = str(uuid4())
    row = PlaybookRunRow(
        run_id=run_id,
        playbook_id=playbook["id"],
        playbook_name=playbook["name"],
        alert_id=alert.alert_id,
        status="running",
        mode=mode,
        steps_log_json="[]",
        triggered_by=triggered_by,
    )
    async with SessionLocal() as session:
        session.add(row)
        await session.commit()
        await session.refresh(row)

    log: list[dict[str, Any]] = []
    awaiting_approval = False
    skipped = False
    failed = False
    for step in playbook["steps"]:
        action = step["action"]
        if action == "request_approval":
            if mode == "approval":
                awaiting_approval = True
                log.append(_log_step(step["id"], action, "pending_approval", {"reason": "Administrator approval is required"}))
            else:
                log.append(_log_step(step["id"], action, "completed", {"reason": "Automatic execution is enabled"}))
            continue
        if action in CONTAINMENT_ACTIONS and action == "block_ip":
            ip = _source_ip(alert, step)
            if ip and _guarded_ip(ip) and not _enabled(os.getenv("SOAR_ALLOW_PRIVATE_IP_BLOCK")):
                skipped = True
                log.append(_log_step(step["id"], action, "skipped", {"reason": "Private, loopback, link-local, and unspecified IP blocking is disabled", "ip": ip}))
                continue
        if mode == "dry_run" and action != "enrich_ip":
            log.append(_log_step(step["id"], action, "dry_run", {"would_execute": True}))
            continue
        if action in CONTAINMENT_ACTIONS and mode == "approval":
            awaiting_approval = True
            log.append(_log_step(step["id"], action, "pending_approval", {"reason": "Administrator approval is required"}))
            continue
        try:
            status, output = await _execute_step(redis_client, alert, step, triggered_by)
        except Exception as exc:
            logger.exception("Playbook %s step %s failed for alert %s", playbook["id"], step["id"], alert.alert_id)
            status, output = "failed", {"reason": str(exc)}
        log.append(_log_step(step["id"], action, status, output))
        if status == "failed":
            failed = True
            break
        if status == "skipped":
            skipped = True

    status = "pending_approval" if awaiting_approval else "failed" if failed else "skipped" if skipped else "completed"
    return await _save_run(run_id, status=status, steps=log)


async def _find_automatic_run(playbook_id: str, alert_id: str) -> PlaybookRunRow | None:
    async with SessionLocal() as session:
        return await session.scalar(select(PlaybookRunRow).where(
            PlaybookRunRow.playbook_id == playbook_id,
            PlaybookRunRow.alert_id == alert_id,
            PlaybookRunRow.triggered_by == "auto-engine",
        ).order_by(PlaybookRunRow.created_at.desc()).limit(1))


async def trigger_alert_playbooks(redis_client: Any, alert: Alert) -> list[PlaybookRunRow]:
    runs = []
    for playbook in load_playbooks():
        if not playbook_matches(playbook, alert):
            continue
        try:
            runs.append(await run_playbook(redis_client, alert, playbook, triggered_by="auto-engine"))
        except Exception:
            logger.exception("Could not run SOAR playbook %s for alert %s", playbook["id"], alert.alert_id)
    return runs


async def approve_run(redis_client: Any, run_id: str, approved_by: str) -> PlaybookRunRow:
    row = await get_run(run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    if row.status != "pending_approval":
        raise HTTPException(status_code=409, detail="Playbook run is not waiting for approval")
    alert = await _alert_for_id(row.alert_id)
    playbook = get_playbook(row.playbook_id)
    if alert is None or playbook is None:
        raise HTTPException(status_code=409, detail="Alert or playbook is no longer available")
    steps_by_id = {step["id"]: step for step in playbook["steps"]}
    log = json.loads(row.steps_log_json or "[]")
    skipped = False
    failed = False
    for entry in log:
        if entry["action"] == "request_approval" and entry["status"] == "pending_approval":
            entry["status"] = "completed"
            entry["output"] = {"approved_by": approved_by}
            entry["timestamp"] = datetime.now(timezone.utc).isoformat()
            continue
        step = steps_by_id.get(entry["step"])
        if not step or entry["status"] != "pending_approval" or entry["action"] not in CONTAINMENT_ACTIONS:
            continue
        action = entry["action"]
        ip = _source_ip(alert, step) if action == "block_ip" else None
        if ip and _guarded_ip(ip) and not _enabled(os.getenv("SOAR_ALLOW_PRIVATE_IP_BLOCK")):
            entry.update(status="skipped", output={"reason": "Private IP blocking is disabled", "ip": ip}, timestamp=datetime.now(timezone.utc).isoformat())
            skipped = True
            continue
        try:
            status, output = await _execute_step(redis_client, alert, step, approved_by)
        except Exception as exc:
            logger.exception("Approved playbook %s step %s failed", row.playbook_id, entry["step"])
            status, output = "failed", {"reason": str(exc)}
        entry.update(status=status, output=output, timestamp=datetime.now(timezone.utc).isoformat())
        failed = failed or status == "failed"
        skipped = skipped or status == "skipped"
    if failed:
        status = "failed"
    elif any(entry["status"] == "pending_approval" for entry in log):
        status = "pending_approval"
    elif skipped:
        status = "skipped"
    else:
        status = "completed"
    return await _save_run(run_id, status=status, steps=log, approved_by=approved_by)


async def reject_run(run_id: str, rejected_by: str, reason: str | None = None) -> PlaybookRunRow:
    row = await get_run(run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Playbook run not found")
    if row.status != "pending_approval":
        raise HTTPException(status_code=409, detail="Playbook run is not waiting for approval")
    log = json.loads(row.steps_log_json or "[]")
    for entry in log:
        if entry["status"] == "pending_approval":
            entry["status"] = "rejected"
            entry["output"] = {"rejected_by": rejected_by, "reason": reason}
            entry["timestamp"] = datetime.now(timezone.utc).isoformat()
    log.append(_log_step("approval_decision", "reject", "rejected", {"rejected_by": rejected_by, "reason": reason}))
    return await _save_run(run_id, status="rejected", steps=log)
