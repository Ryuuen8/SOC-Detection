from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit
from uuid import uuid4

import redis.asyncio as redis
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.alerts.store import backfill_agents, ensure_bootstrap_key, events_for_alert, init_db, list_alerts, prune_events, search_events
from app.api.agents import config_router as agent_config_router, group_router as agent_groups_router, router as agents_router
from app.api.auth import router as auth_router
from app.api.intel import router as intel_router
from app.api.alerts import router as alerts_router
from app.api.forensics import router as forensics_router
from app.api.ueba import router as ueba_router
from app.api.soar import reports_router as reports_router, router as soar_router
from app.core.security import ApiKeyPrincipal, enforce_api_rate_limit, enforce_ingest_rate_limit, require_admin, require_agent_read
from app.engine.correlator import Correlator
from app.engine.registry import RuleRegistry
from app.engine.staleness import run_staleness_scanner
from app.engine.heartbeat_buffer import enqueue_heartbeat, flush_heartbeats_now, run_heartbeat_flusher
from app.ingestor.syslog import start_syslog
from app.schemas.events import Alert, SecurityEvent
from app.workers.stream_worker import initialize_streams, run_alert_worker, run_raw_worker

logger = logging.getLogger("siem.api")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
SYSLOG_HOST = os.getenv("SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "514"))
MAX_PAYLOAD_BYTES = max(1, int(os.getenv("MAX_PAYLOAD_BYTES", str(5 * 1024 * 1024))))
MAX_BATCH_EVENTS = max(1, int(os.getenv("MAX_BATCH_EVENTS", "500")))
STREAM_WORKERS = max(1, int(os.getenv("STREAM_WORKERS", "2")))
EVENT_RETENTION_DAYS = max(1, int(os.getenv("EVENT_RETENTION_DAYS", "30")))
RETENTION_SWEEP_SECONDS = max(60, int(os.getenv("RETENTION_SWEEP_SECONDS", "86400")))
ALLOWLIST = [entry.strip() for entry in os.getenv("SIEM_ALLOWLIST", "").split(",") if entry.strip()]
def _allowed_origins() -> list[str]:
    configured = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000")
    origins = [origin.strip().rstrip("/") for origin in configured.split(",") if origin.strip()]
    if not origins or "*" in origins:
        raise ValueError("ALLOWED_ORIGINS must contain explicit browser origins and cannot include '*'")
    for origin in origins:
        parsed = urlsplit(origin)
        try:
            parsed.port
            valid = (
                parsed.scheme in {"http", "https"} and bool(parsed.hostname)
                and parsed.hostname != "*" and parsed.username is None and parsed.password is None
                and not parsed.path and not parsed.query and not parsed.fragment
            )
        except ValueError:
            valid = False
        if not valid:
            raise ValueError(f"Invalid browser origin in ALLOWED_ORIGINS: {origin!r}")
    return origins


ALLOWED_ORIGINS = _allowed_origins()
RAW_EVENT_STREAM = "stream:raw_events"
SENSITIVE_QUERY_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization", "client_secret",
    "code", "credential", "id_token", "key", "password", "passwd", "refresh_token",
    "secret", "token",
}


def _telemetry_request_path(request: Request) -> str:
    query = []
    for name, value in parse_qsl(request.url.query, keep_blank_values=True):
        normalized = name.casefold().replace("-", "_")
        sensitive = (
            normalized in SENSITIVE_QUERY_KEYS
            or normalized.endswith(("_token", "_key", "_secret", "_password", "_credential"))
            or normalized.startswith(("token_", "key_", "secret_", "password_"))
        )
        query.append((name, "[REDACTED]" if sensitive else value))
    encoded_query = urlencode(query)
    return request.url.path + (f"?{encoded_query}" if encoded_query else "")


class PayloadSizeLimitMiddleware:
    def __init__(self, app: Callable, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST" or scope.get("path") not in {"/api/v1/ingest", "/api/v1/events"}:
            await self.app(scope, receive, send)
            return
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        declared_size = headers.get(b"content-length")
        if declared_size:
            try:
                if int(declared_size) > self.max_bytes:
                    await self._too_large(send, scope.get("path", ""))
                    return
            except ValueError:
                pass
        body = bytearray()
        disconnected = False
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                disconnected = True
                break
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                await self._too_large(send, scope.get("path", ""))
                return
            if not message.get("more_body", False):
                break
        sent = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            if disconnected:
                return {"type": "http.disconnect"}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _too_large(send: Callable, path: str) -> None:
        request_id = str(uuid4())
        body = json.dumps({
            "detail": "Payload exceeds configured maximum size",
            "request_id": request_id,
        }, separators=(",", ":")).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"x-request-id", request_id.encode()),
        ]
        if path.startswith("/api/v1/auth/") or "/keys/" in path or path == "/api/v1/agents":
            headers.append((b"cache-control", b"no-store"))
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})


async def _retention_loop() -> None:
    while True:
        try:
            pruned = await prune_events(EVENT_RETENTION_DAYS)
            if pruned:
                logger.info("Pruned %d normalized events older than %d days", pruned, EVENT_RETENTION_DAYS)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Normalized event retention cleanup failed")
        await asyncio.sleep(RETENTION_SWEEP_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await ensure_bootstrap_key(os.getenv("BOOTSTRAP_API_KEY"))
    await backfill_agents()
    client = redis.from_url(REDIS_URL, decode_responses=True)
    await client.ping()
    registry = RuleRegistry()
    await registry.load_initial()
    await initialize_streams(client)
    correlator = Correlator(client, registry.engine_rules, ALLOWLIST)
    transport, server, syslog_collector = await start_syslog(client, SYSLOG_HOST, SYSLOG_PORT, MAX_PAYLOAD_BYTES)
    app.state.redis = client
    app.state.rules = registry.public_rules()
    app.state.rule_registry = registry
    app.state.correlator = correlator
    app.state.syslog_udp_transport = transport
    app.state.syslog_tcp_server = server
    tasks = [asyncio.create_task(run_raw_worker(client, correlator), name=f"raw-worker-{index}") for index in range(STREAM_WORKERS)]
    tasks.append(asyncio.create_task(run_alert_worker(client), name="alert-writer"))
    tasks.append(asyncio.create_task(registry.watch(lambda rules: _apply_rules(app, correlator, rules)), name="rule-watcher"))
    tasks.append(asyncio.create_task(_retention_loop(), name="event-retention"))
    tasks.append(asyncio.create_task(run_heartbeat_flusher(client), name="agent-heartbeat-flusher"))
    if os.getenv("AGENT_STALENESS_SCANNER_ENABLED", "true").lower() not in {"0", "false", "no", "off"}:
        tasks.append(asyncio.create_task(run_staleness_scanner(client), name="agent-staleness-scanner"))
    app.state.background_tasks = tasks
    app.state.syslog_collector = syslog_collector
    try:
        yield
    finally:
        server.close()
        await server.wait_closed()
        transport.close()
        if syslog_collector.tasks:
            await asyncio.gather(*list(syslog_collector.tasks), return_exceptions=True)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            await flush_heartbeats_now(client)
        except Exception:
            logger.exception("Could not flush remaining agent heartbeats during shutdown")
        await client.aclose()
        from app.alerts.store import engine
        await engine.dispose()


app = FastAPI(title="SOC Detection Platform API", description="Durable event ingestion, normalization, correlation, and alert API", version="2.0.0", lifespan=lifespan)
app.include_router(agent_groups_router, dependencies=[Depends(enforce_api_rate_limit)])
app.include_router(agent_config_router, dependencies=[Depends(enforce_api_rate_limit)])
app.include_router(agents_router, dependencies=[Depends(enforce_api_rate_limit)])
app.include_router(auth_router, dependencies=[Depends(enforce_api_rate_limit)])
app.include_router(intel_router, dependencies=[Depends(enforce_api_rate_limit)])
app.include_router(alerts_router)
app.include_router(forensics_router)
app.include_router(ueba_router)
app.include_router(soar_router)
app.include_router(reports_router)
app.add_middleware(PayloadSizeLimitMiddleware, max_bytes=MAX_PAYLOAD_BYTES)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    expose_headers=["Retry-After", "X-Request-ID"],
)


def _secure_response(response, path: str, request_id: str):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Request-ID"] = request_id
    if path.startswith("/api/v1/auth/") or "/keys/" in path or path == "/api/v1/agents":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.middleware("http")
async def apply_security_headers(request: Request, call_next: Callable):
    request_id = str(uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    request_id = response.headers.get("X-Request-ID", request_id)
    request.state.request_id = request_id
    return _secure_response(response, request.url.path, request_id)


@app.exception_handler(Exception)
async def unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", str(uuid4()))
    logger.error(
        "Unhandled request failure request_id=%s",
        request_id,
        exc_info=(type(exc), exc, exc.__traceback__),
    )
    response = JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "request_id": request_id},
    )
    return _secure_response(response, request.url.path, request_id)


@app.middleware("http")
async def publish_web_access_events(request: Request, call_next: Callable):
    response = await call_next(request)
    client = getattr(request.app.state, "redis", None)
    if client is not None:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "host": {"name": socket.gethostname()},
            "source": {"ip": request.client.host if request.client else None},
            "http": {
                "method": request.method,
                "path": _telemetry_request_path(request),
                "status_code": response.status_code,
                "user_agent": request.headers.get("user-agent"),
            },
            "event": {"category": "web", "outcome": "failure" if response.status_code >= 400 else "success", "action": "http_access_response"},
        }
        envelope = {
            "transport": "http_access",
            "peer_ip": request.client.host if request.client else None,
            "received_at": datetime.now(timezone.utc).isoformat(),
            "raw": json.dumps(event, separators=(",", ":")),
        }
        try:
            await client.xadd(RAW_EVENT_STREAM, {"payload": json.dumps(envelope, separators=(",", ":"))})
        except Exception:
            logger.exception("Could not publish HTTP access telemetry to the SIEM stream")
    return response


@app.get("/")
async def root() -> dict[str, str]:
    return {"status": "running", "docs": "/docs"}


@app.post("/api/v1/ingest", status_code=202)
@app.post("/api/v1/events", status_code=202, include_in_schema=False)
async def ingest(request: Request, principal: ApiKeyPrincipal = Depends(enforce_ingest_rate_limit)) -> dict[str, Any]:
    try:
        raw = (await request.body()).decode("utf-8")
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Request body must be valid UTF-8 JSON") from exc
    batch = isinstance(payload, list)
    events = payload if batch else [payload]
    if not events or any(not isinstance(event, dict) for event in events):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object or a non-empty array of JSON objects")
    if batch and len(events) > MAX_BATCH_EVENTS:
        raise HTTPException(status_code=413, detail=f"Batch exceeds the {MAX_BATCH_EVENTS}-event limit")
    remote_ip = request.client.host if request.client else None
    received_at = datetime.now(timezone.utc).isoformat()
    redis_client = request.app.state.redis
    pipeline_factory = getattr(redis_client, "pipeline", None)
    if callable(pipeline_factory):
        pipeline = pipeline_factory(transaction=False)
        for event in events:
            envelope = {"transport": "http", "peer_ip": remote_ip, "received_at": received_at, "agent_id": principal.agent_id, "source_name": principal.source_name, "raw": json.dumps(event, separators=(",", ":"))}
            pipeline.xadd(RAW_EVENT_STREAM, {"payload": json.dumps(envelope, separators=(",", ":"))})
        stream_ids = await pipeline.execute()
    else:
        stream_ids = []
        for event in events:
            envelope = {"transport": "http", "peer_ip": remote_ip, "received_at": received_at, "agent_id": principal.agent_id, "source_name": principal.source_name, "raw": json.dumps(event, separators=(",", ":"))}
            stream_ids.append(await redis_client.xadd(RAW_EVENT_STREAM, {"payload": json.dumps(envelope, separators=(",", ":"))}))
    if principal.agent_id:
        report = next((event for event in reversed(events) if isinstance(event, dict)), {})
        host = report.get("host") if isinstance(report.get("host"), dict) else {}
        metadata = {
            "hostname": host.get("name"), "os": host.get("os"),
            "os_version": host.get("os_version"), "agent_version": report.get("agent_version"),
            "architecture": host.get("architecture"),
        }
        await enqueue_heartbeat(redis_client, principal.agent_id, metadata)
        await redis_client.delete(f"agent:disconnected_alerted:{principal.agent_id}")
    return {"status": "accepted", "stream_id": stream_ids[0]} if not batch else {"status": "accepted", "count": len(stream_ids), "stream_ids": stream_ids}


def _apply_rules(app: FastAPI, correlator: Correlator, rules: list[dict[str, Any]]) -> None:
    correlator.set_rules(rules)
    app.state.rules = rules


@app.get("/api/v1/alerts", response_model=list[Alert])
async def alerts(limit: int = Query(default=100, ge=1, le=1000), mitre_tactic: str | None = None, rule_id: str | None = None, tactic: str | None = None, technique: str | None = None, triage_status: str | None = None, assigned_to: str | None = None, _: ApiKeyPrincipal = Depends(require_agent_read)) -> list[Alert]:
    return await list_alerts(limit, tactic or mitre_tactic, rule_id, technique, triage_status, assigned_to)


@app.get("/api/v1/alerts/{alert_id}/events", response_model=list[SecurityEvent])
async def alert_events(alert_id: str, _: ApiKeyPrincipal = Depends(require_agent_read)) -> list[SecurityEvent]:
    return await events_for_alert(alert_id)


@app.get("/api/v1/events", response_model=list[SecurityEvent])
async def search_normalized_events(start: datetime | None = None, end: datetime | None = None, source_ip: str | None = None, host_name: str | None = None, user_name: str | None = None, category: str | None = None, event_category: str | None = None, event_outcome: str | None = None, destination_port: int | None = None, http_path: str | None = None, q: str | None = Query(default=None, max_length=500), limit: int = Query(default=100, ge=1, le=1000), offset: int = Query(default=0, ge=0), _: ApiKeyPrincipal = Depends(require_agent_read)) -> list[SecurityEvent]:
    return await search_events(start=start, end=end, source_ip=source_ip, host_name=host_name, user_name=user_name, event_category=category or event_category, event_outcome=event_outcome, destination_port=destination_port, http_path=http_path, query=q, limit=limit, offset=offset)


@app.get("/api/v1/rules")
async def rules(_: ApiKeyPrincipal = Depends(require_agent_read)) -> list[dict[str, Any]]:
    return app.state.rule_registry.public_rules()


@app.post("/api/v1/admin/rules/reload")
async def reload_rules(_: ApiKeyPrincipal = Depends(require_admin)) -> dict[str, Any]:
    result = await app.state.rule_registry.reload()
    if not result["rejected"]:
        _apply_rules(app, app.state.correlator, app.state.rule_registry.engine_rules)
    return result


@app.get("/api/v1/health")
async def health() -> dict[str, str]:
    try:
        await app.state.redis.ping()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Redis unavailable") from exc
    return {"status": "ok"}
