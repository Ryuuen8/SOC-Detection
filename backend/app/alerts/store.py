from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.schemas.events import Alert, SecurityEvent

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./siem.db")
engine = create_async_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class ApiKeyRow(Base):
    __tablename__ = "api_keys"
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    source_name: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(default=True, index=True)
    is_admin: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class NormalizedEventRow(Base):
    __tablename__ = "normalized_events"
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, index=True)
    http_path: Mapped[str | None] = mapped_column(Text)
    http_status_code: Mapped[int | None] = mapped_column(Integer)
    process_command_line: Mapped[str | None] = mapped_column(Text)
    host_name: Mapped[str | None] = mapped_column(String(255), index=True)
    user_name: Mapped[str | None] = mapped_column(String(255), index=True)
    event_category: Mapped[str] = mapped_column(String(100), index=True)
    event_outcome: Mapped[str] = mapped_column(String(32), index=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(100))
    mitre_technique: Mapped[str | None] = mapped_column(String(32))
    rule_uuid: Mapped[str | None] = mapped_column(String(36))
    references: Mapped[str] = mapped_column("rule_references", Text, default="[]")
    event_payload: Mapped[str] = mapped_column(Text)
    raw_log: Mapped[str] = mapped_column(Text, default="")


class AlertRow(Base):
    __tablename__ = "alerts"
    alert_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_uuid: Mapped[str | None] = mapped_column(String(36))
    references: Mapped[str] = mapped_column("rule_references", Text, default="[]")
    correlated_rule_ids: Mapped[str] = mapped_column(Text, default="[]")
    mitre_techniques: Mapped[str] = mapped_column(Text, default="[]")
    rule_name: Mapped[str] = mapped_column(String(200))
    severity: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text, default="")
    mitre_tactic: Mapped[str] = mapped_column(String(100))
    mitre_technique: Mapped[str] = mapped_column(String(32))
    matched_events: Mapped[str] = mapped_column(Text, default="[]")
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    host_name: Mapped[str | None] = mapped_column(String(255), index=True)
    user_name: Mapped[str | None] = mapped_column(String(255), index=True)
    status: Mapped[str] = mapped_column(String(32), default="open")
    response: Mapped[str | None] = mapped_column(Text)


class AlertEventRow(Base):
    __tablename__ = "alert_events"
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.alert_id", ondelete="CASCADE"), primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("normalized_events.event_id", ondelete="CASCADE"), primary_key=True)


Index("ix_normalized_events_host_timestamp", NormalizedEventRow.host_name, NormalizedEventRow.timestamp)
Index("ix_normalized_events_user_timestamp", NormalizedEventRow.user_name, NormalizedEventRow.timestamp)
Index("ix_alert_events_event_id", AlertEventRow.event_id)


def hash_api_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


async def init_db() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        # Upgrade databases created before reconnaissance fields existed.
        additions = {
            "normalized_events": {"destination_ip": "VARCHAR(64)", "destination_port": "INTEGER", "http_path": "TEXT", "http_status_code": "INTEGER", "process_command_line": "TEXT", "mitre_tactic": "VARCHAR(100)", "mitre_technique": "VARCHAR(32)", "rule_uuid": "VARCHAR(36)", "rule_references": "TEXT DEFAULT '[]'"},
            "alerts": {"rule_uuid": "VARCHAR(36)", "rule_references": "TEXT DEFAULT '[]'", "correlated_rule_ids": "TEXT DEFAULT '[]'", "mitre_techniques": "TEXT DEFAULT '[]'"},
        }
        for table, columns_to_add in additions.items():
            for name, kind in columns_to_add.items():
                if engine.url.get_backend_name() == "sqlite":
                    columns = {row[1] for row in (await connection.exec_driver_sql(f"PRAGMA table_info({table})")).all()}
                    if name not in columns:
                        await connection.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
                elif engine.url.get_backend_name() == "postgresql":
                    await connection.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {kind}")


async def ensure_bootstrap_key(value: str | None) -> None:
    async with SessionLocal() as session:
        if not value:
            await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id == "bootstrap"))
            await session.commit()
            return
        digest = hash_api_key(value)
        await session.execute(delete(ApiKeyRow).where(ApiKeyRow.agent_id == "bootstrap", ApiKeyRow.key_hash != digest))
        row = await session.get(ApiKeyRow, digest)
        if row:
            row.is_active = True
            row.is_admin = True
            row.source_name = "Environment bootstrap key"
        else:
            session.add(ApiKeyRow(key_hash=digest, agent_id="bootstrap", source_name="Environment bootstrap key", is_active=True, is_admin=True))
        await session.commit()


async def create_api_key_record(agent_id: str, source_name: str, is_admin: bool = False) -> str:
    token = secrets.token_urlsafe(32)
    async with SessionLocal() as session:
        session.add(ApiKeyRow(key_hash=hash_api_key(token), agent_id=agent_id, source_name=source_name, is_active=True, is_admin=is_admin))
        await session.commit()
    return token


async def get_api_key(value: str) -> ApiKeyRow | None:
    async with SessionLocal() as session:
        row = await session.get(ApiKeyRow, hash_api_key(value))
        if row and row.is_active:
            return row
        return None


def _sanitize_nuls(value: Any) -> Any:
    """Keep PostgreSQL text values valid while preserving NUL bytes visibly."""
    if isinstance(value, str):
        return value.replace("\x00", "\\0")
    if isinstance(value, dict):
        return {key: _sanitize_nuls(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_sanitize_nuls(item) for item in value]
    return value


def _event_row(event: SecurityEvent) -> dict[str, Any]:
    # NUL bytes can occur in any decoded field, not only raw_log. Sanitize both
    # the indexed columns and the JSON payload before passing them to PostgreSQL.
    payload = _sanitize_nuls(event.model_dump(by_alias=True))
    row = {"event_id": event.event_id, "timestamp": event.timestamp, "source_ip": event.source.ip, "destination_ip": event.destination.ip, "destination_port": event.destination.port, "http_path": event.http.path, "http_status_code": event.http.status_code, "process_command_line": event.process.command_line, "host_name": event.host.name, "user_name": event.user.name, "event_category": event.event_category, "event_outcome": event.event_outcome, "mitre_tactic": event.mitre_tactic, "mitre_technique": event.mitre_technique, "rule_uuid": event.rule_uuid, "references": json.dumps(event.references), "event_payload": json.dumps(payload, separators=(",", ":"), default=str), "raw_log": payload["raw_log"]}
    return _sanitize_nuls(row)


async def persist_events(events: list[SecurityEvent]) -> None:
    if not events:
        return
    rows = [_event_row(event) for event in events]
    dialect = engine.url.get_backend_name()
    async with SessionLocal() as session:
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert
        else:
            from sqlalchemy import insert
        await session.execute(insert(NormalizedEventRow).values(rows).on_conflict_do_nothing(index_elements=["event_id"]))
        await session.commit()


async def save_alert(alert: Alert) -> None:
    async with SessionLocal() as session:
        row = await session.get(AlertRow, alert.alert_id)
        if row is None:
            row = AlertRow(**{**alert.model_dump(exclude={"matched_events", "response", "references", "correlated_rule_ids", "mitre_techniques"}), "references": json.dumps(alert.references), "correlated_rule_ids": json.dumps(alert.correlated_rule_ids), "mitre_techniques": json.dumps(alert.mitre_techniques), "matched_events": json.dumps(alert.matched_events), "response": json.dumps(alert.response) if alert.response else None})
            session.add(row)
            await session.flush()
        existing = set((await session.scalars(select(AlertEventRow.event_id).where(AlertEventRow.alert_id == alert.alert_id))).all())
        missing = [{"alert_id": alert.alert_id, "event_id": event_id} for event_id in dict.fromkeys(alert.matched_events) if event_id not in existing]
        if missing:
            dialect = engine.url.get_backend_name()
            if dialect == "postgresql":
                from sqlalchemy.dialects.postgresql import insert
            elif dialect == "sqlite":
                from sqlalchemy.dialects.sqlite import insert
            else:
                from sqlalchemy import insert
            await session.execute(insert(AlertEventRow).values(missing).on_conflict_do_nothing(index_elements=["alert_id", "event_id"]))
        await session.commit()


def _alert_model(row: AlertRow) -> Alert:
    return Alert(alert_id=row.alert_id, timestamp=row.timestamp, rule_id=row.rule_id, rule_uuid=row.rule_uuid, references=json.loads(row.references or "[]"), correlated_rule_ids=json.loads(row.correlated_rule_ids or "[]"), mitre_techniques=json.loads(row.mitre_techniques or "[]"), rule_name=row.rule_name, severity=row.severity, description=row.description, mitre_tactic=row.mitre_tactic, mitre_technique=row.mitre_technique, matched_events=json.loads(row.matched_events), source_ip=row.source_ip, host_name=row.host_name, user_name=row.user_name, status=row.status, response=json.loads(row.response) if row.response else None)


async def list_alerts(limit: int = 100, mitre_tactic: str | None = None, rule_id: str | None = None, mitre_technique: str | None = None) -> list[Alert]:
    statement = select(AlertRow)
    if mitre_tactic: statement = statement.where(AlertRow.mitre_tactic == mitre_tactic)
    if rule_id: statement = statement.where(AlertRow.rule_id == rule_id)
    if mitre_technique: statement = statement.where(AlertRow.mitre_technique == mitre_technique)
    async with SessionLocal() as session:
        rows = (await session.scalars(statement.order_by(AlertRow.timestamp.desc()).limit(limit))).all()
        return [_alert_model(row) for row in rows]


async def search_events(*, start: datetime | None = None, end: datetime | None = None, source_ip: str | None = None, host_name: str | None = None, user_name: str | None = None, event_category: str | None = None, event_outcome: str | None = None, destination_port: int | None = None, http_path: str | None = None, query: str | None = None, limit: int = 100, offset: int = 0) -> list[SecurityEvent]:
    statement = select(NormalizedEventRow)
    if start:
        statement = statement.where(NormalizedEventRow.timestamp >= start)
    if end:
        statement = statement.where(NormalizedEventRow.timestamp <= end)
    for column, value in ((NormalizedEventRow.source_ip, source_ip), (NormalizedEventRow.host_name, host_name), (NormalizedEventRow.user_name, user_name), (NormalizedEventRow.event_category, event_category), (NormalizedEventRow.event_outcome, event_outcome)):
        if value:
            statement = statement.where(column == value)
    if query:
        statement = statement.where(NormalizedEventRow.raw_log.ilike(f"%{query}%"))
    if destination_port is not None: statement = statement.where(NormalizedEventRow.destination_port == destination_port)
    if http_path: statement = statement.where(NormalizedEventRow.http_path == http_path)
    statement = statement.order_by(NormalizedEventRow.timestamp.desc()).offset(offset).limit(limit)
    async with SessionLocal() as session:
        rows = (await session.scalars(statement)).all()
        return [SecurityEvent.model_validate_json(row.event_payload) for row in rows]


async def events_for_alert(alert_id: str) -> list[SecurityEvent]:
    statement = select(NormalizedEventRow).join(AlertEventRow, AlertEventRow.event_id == NormalizedEventRow.event_id).where(AlertEventRow.alert_id == alert_id).order_by(NormalizedEventRow.timestamp.asc())
    async with SessionLocal() as session:
        rows = (await session.scalars(statement)).all()
        return [SecurityEvent.model_validate_json(row.event_payload) for row in rows]


async def prune_events(retention_days: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    stale_ids = select(NormalizedEventRow.event_id).where(NormalizedEventRow.timestamp < cutoff)
    async with SessionLocal() as session:
        await session.execute(delete(AlertEventRow).where(AlertEventRow.event_id.in_(stale_ids)))
        result = await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.timestamp < cutoff))
        await session.commit()
        return int(result.rowcount or 0)
