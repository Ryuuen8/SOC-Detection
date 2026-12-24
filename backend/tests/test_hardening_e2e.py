from __future__ import annotations

import json
import uuid

import httpx
import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete

from app.alerts.store import ApiKeyRow, SessionLocal, create_api_key_record, engine, init_db, revoke_api_keys
from app.api.main import MAX_BATCH_EVENTS, MAX_PAYLOAD_BYTES, app
from app.core.security import ApiKeyPrincipal, enforce_ingest_rate_limit
from app.engine.active_response import dispatch_task, validate_action
from app.engine.registry import RuleRegistry
from app.enrichment.ioc_feeds import _validated_feed_url


class FakeRedis:
    def __init__(self) -> None:
        self.streams: list[dict[str, str]] = []
        self.rate_counts: dict[str, int] = {}

    async def xadd(self, _stream: str, values: dict[str, str]) -> str:
        self.streams.append(values)
        return f"{len(self.streams)}-0"

    async def eval(self, _script: str, _numkeys: int, key: str, *_args: object) -> list[int]:
        count = self.rate_counts.get(key, 0) + 1
        self.rate_counts[key] = count
        return [count, 60_000]


@pytest_asyncio.fixture(autouse=True)
async def initialized_database():
    await engine.dispose()
    await init_db()
    yield
    await engine.dispose()


@pytest.fixture
def api_state():
    previous_override = app.dependency_overrides.get(enforce_ingest_rate_limit)
    fake = FakeRedis()
    app.state.redis = fake
    app.dependency_overrides[enforce_ingest_rate_limit] = lambda: ApiKeyPrincipal(
        agent_id=None,
        source_name="hardening-test",
        is_admin=False,
        key_hash="test-key-hash",
    )
    yield fake
    app.dependency_overrides.pop(enforce_ingest_rate_limit, None)
    if previous_override is not None:
        app.dependency_overrides[enforce_ingest_rate_limit] = previous_override
    app.state._state.pop("redis", None)


@pytest.mark.asyncio
async def test_ingest_rejects_oversized_payload_and_batches(api_state):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://test",
    ) as client:
        too_large = await client.post(
            "/api/v1/ingest",
            content=b" " * (MAX_PAYLOAD_BYTES + 1),
            headers={"content-type": "application/json"},
        )
        too_many = await client.post(
            "/api/v1/ingest",
            json=[{} for _ in range(MAX_BATCH_EVENTS + 1)],
        )
    assert too_large.status_code == 413
    assert too_large.headers["x-request-id"] == too_large.json()["request_id"]
    assert too_many.status_code == 413


@pytest.mark.asyncio
async def test_ingest_accepts_sparse_events_and_keeps_markup_inert(api_state):
    payload = {
        "event": {"category": "process"},
        "process": {"command_line": "<script>alert('x')</script>"},
        "http": {"path": "/<img src=x onerror=alert(1)>"},
        "raw_log": "<b>untrusted text</b>",
    }
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/api/v1/ingest", json=payload)
    assert response.status_code == 202
    stored = json.loads(api_state.streams[0]["payload"])
    raw_event = json.loads(stored["raw"])
    assert raw_event["process"]["command_line"] == payload["process"]["command_line"]
    assert raw_event["http"]["path"] == payload["http"]["path"]
    assert raw_event["raw_log"] == payload["raw_log"]


@pytest.mark.asyncio
async def test_security_headers_cors_and_sanitized_server_errors(api_state):
    path = f"/hardening-error-{uuid.uuid4().hex}"

    async def fail() -> None:
        raise RuntimeError("database password must not reach clients")

    app.add_api_route(path, fail, methods=["GET"])
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://test",
        ) as client:
            query_secret = "do-not-log-query-secret"
            response = await client.get(
                f"/?token={query_secret}",
                headers={"Origin": "http://localhost:5173"},
            )
            preflight = await client.options(
                "/",
                headers={
                    "Origin": "http://localhost:5173",
                    "Access-Control-Request-Method": "GET",
                },
            )
            failed = await client.get(path)
    finally:
        app.router.routes[:] = [route for route in app.router.routes if getattr(route, "path", None) != path]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    access_event = json.loads(json.loads(api_state.streams[0]["payload"])["raw"])
    assert access_event["http"]["path"] == "/?token=%5BREDACTED%5D"
    assert query_secret not in json.dumps(api_state.streams)
    assert preflight.status_code == 200
    assert failed.status_code == 500
    assert failed.json()["detail"] == "Internal server error"
    assert "password" not in failed.text
    assert failed.headers["x-request-id"] == failed.json()["request_id"]


@pytest.mark.asyncio
async def test_auth_rate_limit_is_enforced(api_state, monkeypatch):
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MIN", "1")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        first = await client.get("/api/v1/auth/config")
        second = await client.get("/api/v1/auth/config")
    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["retry-after"]


@pytest.mark.asyncio
async def test_revoked_api_key_and_invalid_bearer_are_unauthorized(api_state):
    agent_id = f"hardening-revoked-{uuid.uuid4().hex[:8]}"
    token = await create_api_key_record(agent_id, "hardening test")
    await revoke_api_keys(agent_id)
    ingest_override = app.dependency_overrides.pop(enforce_ingest_rate_limit)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            revoked = await client.post("/api/v1/ingest", headers={"X-API-Key": token}, json={})
            invalid = await client.get("/api/v1/auth/me", headers={"Authorization": "Bearer expired-or-invalid"})
        assert revoked.status_code == 401
        assert invalid.status_code == 401
    finally:
        app.dependency_overrides[enforce_ingest_rate_limit] = ingest_override
        async with SessionLocal() as session:
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id))
            await session.commit()


def test_rule_regex_and_remote_feed_url_validation(tmp_path):
    rules = tmp_path / "bad.yml"
    rules.write_text(
        "rules:\n"
        "  - rule_id: bad-regex\n"
        "    name: Invalid regex fixture\n"
        "    severity: 3\n"
        "    selection:\n"
        "      process.name|re: '['\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid regex"):
        RuleRegistry(tmp_path)._read_files()
    with pytest.raises(ValueError, match="HTTPS"):
        _validated_feed_url("file:///etc/passwd")
    with pytest.raises(ValueError, match="HTTPS"):
        _validated_feed_url("https://user:pass@example.test/feed")


@pytest.mark.asyncio
async def test_active_response_requires_opt_in_and_rejects_unsafe_targets(monkeypatch, api_state):
    monkeypatch.setenv("ALLOW_ACTIVE_RESPONSE", "false")
    with pytest.raises(HTTPException) as disabled:
        await dispatch_task(api_state, agent_id="unused", action="collect_diagnostics", parameters={})
    assert disabled.value.status_code == 403
    with pytest.raises(HTTPException) as private_ip:
        validate_action("block_ip", {"ip": "192.168.1.50"})
    assert private_ip.value.status_code == 422
    with pytest.raises(HTTPException) as invalid_pid:
        validate_action("kill_process", {"pid": -4})
    assert invalid_pid.value.status_code == 422


def test_api_rate_limit_policies_are_scoped_by_route_family():
    from app.core.security import _api_rate_policy

    assert _api_rate_policy("/api/v1/auth/me")[0] == "auth"
    assert _api_rate_policy("/api/v1/agents")[0] == "agents"
    assert _api_rate_policy("/api/v1/intel/ip/8.8.8.8")[0] == "intel-ip"
