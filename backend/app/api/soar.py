from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.core.security import ApiKeyPrincipal, require_scope, require_soc_admin, require_soc_read
from app.soar.runner import (
    approve_run,
    effective_mode,
    get_playbook,
    list_runs,
    load_playbooks,
    reject_run,
    run_payload,
    run_playbook,
    _alert_for_id,
)

router = APIRouter(prefix="/api/v1/soar", tags=["SOAR"])


class RejectRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=1000)


@router.get("/playbooks")
async def get_playbooks(_: ApiKeyPrincipal = Depends(require_soc_read)) -> list[dict[str, Any]]:
    return [{
        "id": playbook["id"],
        "name": playbook["name"],
        "description": playbook.get("description", ""),
        "trigger": playbook["trigger"],
        "mode": effective_mode(playbook),
        "configured_mode": playbook.get("mode", "dry_run"),
        "steps": playbook["steps"],
    } for playbook in load_playbooks()]


@router.get("/runs")
async def get_runs(
    status: str | None = Query(default=None, max_length=32),
    alert_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=100, ge=1, le=500),
    _: ApiKeyPrincipal = Depends(require_soc_read),
) -> list[dict[str, Any]]:
    rows = await list_runs(limit=limit, status=status, alert_id=alert_id)
    return [run_payload(row) for row in rows]


@router.post("/alerts/{alert_id}/run/{playbook_id}", status_code=201)
async def manual_run(
    alert_id: str,
    playbook_id: str,
    request: Request,
    principal: ApiKeyPrincipal = Depends(require_scope("soc:write")),
) -> dict[str, Any]:
    playbook = get_playbook(playbook_id)
    if playbook is None:
        raise HTTPException(status_code=404, detail="Playbook not found")
    alert = await _alert_for_id(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    row = await run_playbook(
        request.app.state.redis,
        alert,
        playbook,
        triggered_by=principal.source_name,
        manual=True,
    )
    return run_payload(row)


@router.post("/runs/{run_id}/approve")
async def approve(
    run_id: str,
    request: Request,
    principal: ApiKeyPrincipal = Depends(require_soc_admin),
) -> dict[str, Any]:
    return run_payload(await approve_run(request.app.state.redis, run_id, principal.source_name))


@router.post("/runs/{run_id}/reject")
async def reject(
    run_id: str,
    body: RejectRequest | None = None,
    principal: ApiKeyPrincipal = Depends(require_scope("soc:write")),
) -> dict[str, Any]:
    return run_payload(await reject_run(run_id, principal.source_name, body.reason if body else None))


reports_router = APIRouter(prefix="/api/v1/reports", tags=["incident reports"])


def _markdown_report(report: dict[str, Any]) -> str:
    alert = report["alert"]
    lines = [
        f"# Incident Report: {alert['rule_name']}",
        "",
        "## Executive Summary",
        f"- Alert ID: `{alert['alert_id']}`",
        f"- Rule ID: `Rule {alert.get('rule_number') or alert['rule_id']}` — {alert['rule_name']}",
        f"- Severity: `{alert['severity']}`",
        f"- Detected tool: `{alert.get('detected_tool') or 'unknown'}`",
        f"- MITRE: `{alert.get('mitre_tactic') or 'N/A'}` / `{alert.get('mitre_technique') or 'N/A'}`",
        f"- Triage: `{alert.get('triage_status') or 'new'}`; assignee: `{alert.get('assigned_to') or 'unassigned'}`",
        f"- Host/user/source IP: `{alert.get('host_name') or 'N/A'}` / `{alert.get('user_name') or 'N/A'}` / `{alert.get('source_ip') or 'N/A'}`",
        "",
        "## IP Tracker and Network Context",
        "| IP | Direction | Scope | GeoIP | ASN / Org | IOC | Reputation |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    peers = report["ip_tracker"]["network_peers"]
    if peers:
        for peer in peers:
            geo = " / ".join(str(value) for value in (peer.get("city"), peer.get("country_code")) if value) or "N/A"
            asn = " / ".join(str(value) for value in (peer.get("asn"), peer.get("asn_org")) if value) or "N/A"
            lines.append(f"| {peer.get('ip') or 'N/A'} | {peer.get('direction') or 'N/A'} | {peer.get('scope') or 'N/A'} | {geo} | {asn} | {peer.get('is_ioc', False)} | {peer.get('reputation') or 'N/A'} |")
    else:
        lines.append("| N/A | N/A | N/A | N/A | N/A | N/A | N/A |")
    enrichment = alert.get("enrichment") or {}
    source_intel = enrichment.get("source_ip") or {}
    if source_intel:
        lines.extend(["", f"Source IP intelligence: `{source_intel}`"])
    lines.extend(["", "## UEBA Behavioral Context"])
    ueba = alert.get("ueba") or {}
    if ueba:
        lines.append(f"- Explanation: {ueba.get('explanation') or ueba.get('reason') or 'Behavioral signal recorded'}")
        for key in ("anomaly_type", "z_score", "baseline_mean", "baseline_std", "observed_value", "risk_score"):
            if key in ueba:
                lines.append(f"- {key.replace('_', ' ').title()}: `{ueba[key]}`")
    else:
        lines.append("No UEBA metadata was attached to this alert.")
    lines.extend(["", "## Process Execution Tree"])
    tree = report["forensics"]["process_tree"]
    if tree:
        def append_nodes(nodes: list[dict[str, Any]], depth: int = 0) -> None:
            for node in nodes:
                lines.append(f"{'  ' * depth}- `{node.get('name') or 'unknown'}` ({node.get('command_line') or 'no command line'})")
                append_nodes(node.get("children") or [], depth + 1)
        append_nodes(tree)
    else:
        lines.append("No process execution data was observed in the report window.")
    lines.extend(["", "## Key Timeline Events"])
    timeline = report["forensics"]["timeline"]
    if timeline:
        for item in timeline:
            detail = item.get("alert") or item.get("event") or {}
            name = detail.get("rule_name") or detail.get("event", {}).get("action") or detail.get("event", {}).get("category") or item["kind"]
            lines.append(f"- `{item['timestamp']}` — **{item['kind']}**: {name}")
    else:
        lines.append("No events were observed in the report window.")
    lines.extend(["", "## SOAR Actions and Audit Trail"])
    if report["soar_runs"]:
        for run in report["soar_runs"]:
            lines.append(f"- **{run['playbook_name']}** (`{run['run_id']}`): `{run['status']}` ({run['mode']})")
            for step in run["steps_log"]:
                lines.append(f"  - {step['step']} / `{step['action']}`: `{step['status']}` — {step.get('output', {})}")
    else:
        lines.append("No SOAR playbook runs are recorded for this alert.")
    if alert.get("triage_notes"):
        lines.extend(["", "## Analyst and Automation Notes"])
        for note in alert["triage_notes"]:
            lines.append(f"- `{note.get('timestamp', 'unknown')}` **{note.get('author', 'unknown')}**: {note.get('note', '')}")
    return "\n".join(lines) + "\n"


@reports_router.get("/alerts/{alert_id}")
async def incident_report(
    alert_id: str,
    request: Request,
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
    _: ApiKeyPrincipal = Depends(require_soc_read),
):
    from fastapi.responses import PlainTextResponse

    from app.api.forensics import build_alert_context
    from app.soar.runner import list_runs, run_payload

    context = await build_alert_context(alert_id, request.app.state.redis, 5)
    runs = await list_runs(limit=500, alert_id=alert_id)
    report = {
        "alert": context["alert"],
        "executive_summary": {
            "rule_id": context["alert"].get("rule_id"),
            "rule_number": context["alert"].get("rule_number"),
            "severity": context["alert"].get("severity"),
            "detected_tool": context["alert"].get("detected_tool"),
            "mitre_tactic": context["alert"].get("mitre_tactic"),
            "mitre_technique": context["alert"].get("mitre_technique"),
            "triage_status": context["alert"].get("triage_status"),
            "assignee": context["alert"].get("assigned_to"),
            "notes": context["alert"].get("triage_notes", []),
        },
        "ip_tracker": {
            "source_ip": context["alert"].get("enrichment", {}).get("source_ip"),
            "network_peers": context["network_peers"],
        },
        "ueba": context["alert"].get("ueba", {}),
        "forensics": {
            "window": context["window"],
            "timeline": context["timeline"],
            "process_tree": context["process_tree"],
        },
        "soar_runs": [run_payload(row) for row in runs],
    }
    if format == "json":
        return report
    return PlainTextResponse(_markdown_report(report), media_type="text/markdown; charset=utf-8")
