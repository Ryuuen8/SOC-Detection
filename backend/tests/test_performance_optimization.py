import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.alerts import store
from app.alerts.store import AlertEventRow, AlertRow, Base, NormalizedEventRow
from app.engine.registry import RuleRegistry


def test_rule_engine_caches_compiled_metadata_without_exposing_it():
    registry = RuleRegistry()
    registry._publish_rules(registry._read_files())

    first_engine_rules = registry.engine_rules
    second_engine_rules = registry.engine_rules

    assert first_engine_rules is not second_engine_rules
    assert first_engine_rules[0]["_compiled_field_specs"] is second_engine_rules[0]["_compiled_field_specs"]
    public_rules = registry.public_rules()
    json.dumps(public_rules)
    assert all("_compiled_regexes" not in rule and "_compiled_field_specs" not in rule for rule in public_rules)


@pytest.mark.asyncio
async def test_prune_events_batches_deletes_and_preserves_alerts(monkeypatch):
    test_engine = create_async_engine("sqlite+aiosqlite://")
    try:
        async with test_engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        monkeypatch.setattr(store, "SessionLocal", async_sessionmaker(test_engine, expire_on_commit=False))
        now = datetime.now(timezone.utc)
        stale = now - timedelta(days=31)
        alert_id = "00000000-0000-4000-8000-000000000001"

        async with store.SessionLocal() as session:
            session.add_all([
                NormalizedEventRow(
                    event_id=f"old-{index}",
                    timestamp=stale,
                    event_category="auth",
                    event_outcome="success",
                    references="[]",
                    event_payload="{}",
                    raw_log="",
                )
                for index in range(3)
            ])
            session.add(NormalizedEventRow(
                event_id="recent",
                timestamp=now,
                event_category="auth",
                event_outcome="success",
                references="[]",
                event_payload="{}",
                raw_log="",
            ))
            session.add(AlertRow(
                alert_id=alert_id,
                timestamp=stale,
                rule_id="1001",
                rule_name="Historical alert",
                severity=7,
                mitre_tactic="Credential Access",
                mitre_technique="T1110",
            ))
            session.add(AlertEventRow(alert_id=alert_id, event_id="old-0"))
            await session.commit()

        assert await store.prune_events(retention_days=30, batch_size=1) == 3

        async with store.SessionLocal() as session:
            remaining_events = await session.scalar(select(func.count()).select_from(NormalizedEventRow))
            remaining_alerts = await session.scalar(select(func.count()).select_from(AlertRow))
            remaining_links = await session.scalar(select(func.count()).select_from(AlertEventRow))
        assert remaining_events == 1
        assert remaining_alerts == 1
        assert remaining_links == 0
    finally:
        await test_engine.dispose()
