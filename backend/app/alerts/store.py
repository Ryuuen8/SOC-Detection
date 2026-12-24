from __future__ import annotations

import hashlib
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, delete, inspect, select, func, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.schema import CreateColumn

from app.schemas.events import Alert, SecurityEvent

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./siem.db")
DATABASE_POOL_SIZE = max(1, int(os.getenv("DB_POOL_SIZE", os.getenv("DATABASE_POOL_SIZE", "10"))))
DATABASE_MAX_OVERFLOW = max(0, int(os.getenv("DB_MAX_OVERFLOW", os.getenv("DATABASE_MAX_OVERFLOW", "10"))))
DATABASE_POOL_TIMEOUT = max(1, int(os.getenv("DB_POOL_TIMEOUT", os.getenv("DATABASE_POOL_TIMEOUT", "30"))))
engine_options: dict[str, Any] = {"pool_pre_ping": True}
if ":memory:" not in DATABASE_URL:
    engine_options.update(
        pool_size=DATABASE_POOL_SIZE,
        max_overflow=DATABASE_MAX_OVERFLOW,
        pool_timeout=DATABASE_POOL_TIMEOUT,
        pool_recycle=1800,
    )
engine = create_async_engine(DATABASE_URL, **engine_options)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class ApiKeyRow(Base):
    __tablename__ = "api_keys"
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    key_id: Mapped[str] = mapped_column(String(36), unique=True, default=lambda: str(uuid.uuid4()))
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    source_name: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(default=True, index=True)
    is_admin: Mapped[bool] = mapped_column(default=False)
    principal_type: Mapped[str] = mapped_column(String(32), default="analyst", server_default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AgentRow(Base):
    __tablename__ = "agents"
    agent_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    architecture: Mapped[str | None] = mapped_column(String(64), nullable=True)
    groups: Mapped[str] = mapped_column(Text, default="[]")
    labels: Mapped[str] = mapped_column(Text, default="{}")
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    enrollment_method: Mapped[str | None] = mapped_column(String(64), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class AgentConfigRow(Base):
    __tablename__ = "agent_configs"
    __table_args__ = (UniqueConstraint("scope_type", "scope_id", name="uq_agent_config_scope"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope_type: Mapped[str] = mapped_column(String(32), index=True)
    scope_id: Mapped[str] = mapped_column(String(128), index=True)
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    updated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class AgentTaskRow(Base):
    __tablename__ = "agent_tasks"
    task_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    action: Mapped[str] = mapped_column(String(64))
    parameters_json: Mapped[str] = mapped_column(Text, default="{}")
    alert_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    result_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PlaybookRunRow(Base):
    __tablename__ = "playbook_runs"
    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    playbook_id: Mapped[str] = mapped_column(String(128), index=True)
    playbook_name: Mapped[str] = mapped_column(String(255))
    alert_id: Mapped[str] = mapped_column(String(128), index=True)
    status: Mapped[str] = mapped_column(String(32), index=True)
    mode: Mapped[str] = mapped_column(String(16))
    steps_log_json: Mapped[str] = mapped_column(Text, default="[]")
    triggered_by: Mapped[str] = mapped_column(String(128))
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class NormalizedEventRow(Base):
    __tablename__ = "normalized_events"
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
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
    rule_number: Mapped[int | None] = mapped_column(Integer, index=True)
    rule_uuid: Mapped[str | None] = mapped_column(String(36))
    detected_tool: Mapped[str] = mapped_column(String(128), default="unknown/native-shell")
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
    enrichment: Mapped[str] = mapped_column(Text, default="{}")
    ueba: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    ioc_matched: Mapped[bool] = mapped_column(Boolean, default=False)
    triage_status: Mapped[str] = mapped_column(String(32), default="new", server_default="new", index=True)
    assigned_to: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    triage_notes: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class AlertSuppressionRow(Base):
    __tablename__ = "alert_suppressions"
    suppression_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    host_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    reason: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)


class AlertEventRow(Base):
    __tablename__ = "alert_events"
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.alert_id", ondelete="CASCADE"), primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("normalized_events.event_id", ondelete="CASCADE"), primary_key=True)


Index("ix_normalized_events_host_timestamp_desc", NormalizedEventRow.host_name, NormalizedEventRow.timestamp.desc())
Index("ix_normalized_events_user_timestamp", NormalizedEventRow.user_name, NormalizedEventRow.timestamp)
Index("ix_alert_events_event_id", AlertEventRow.event_id)
Index("ix_alerts_timestamp_severity", AlertRow.timestamp.desc(), AlertRow.severity)
Index("ix_alerts_triage_timestamp", AlertRow.triage_status, AlertRow.timestamp.desc())
Index(
    "ix_alerts_open_timestamp_severity",
    AlertRow.timestamp.desc(),
    AlertRow.severity,
    postgresql_where=AlertRow.triage_status.in_(("new", "investigating")),
    sqlite_where=AlertRow.triage_status.in_(("new", "investigating")),
)


def hash_api_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


async def init_db() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        # Upgrade databases created before reconnaissance fields existed.
        additions = {
            "api_keys": [
                Column("key_id", String(36), nullable=True),
                Column("principal_type", String(32), nullable=True, server_default=text("'analyst'")),
            ],
            "normalized_events": [
                Column("agent_id", String(128), nullable=True),
                Column("destination_ip", String(64), nullable=True),
                Column("destination_port", Integer, nullable=True),
                Column("http_path", Text, nullable=True),
                Column("http_status_code", Integer, nullable=True),
                Column("process_command_line", Text, nullable=True),
                Column("mitre_tactic", String(100), nullable=True),
                Column("mitre_technique", String(32), nullable=True),
                Column("rule_uuid", String(36), nullable=True),
                Column("rule_references", Text, nullable=True, server_default=text("'[]'")),
            ],
            "alerts": [
                Column("rule_number", Integer, nullable=True),
                Column("detected_tool", String(128), nullable=True, server_default=text("'unknown/native-shell'")),
                Column("rule_uuid", String(36), nullable=True),
                Column("rule_references", Text, nullable=True, server_default=text("'[]'")),
                Column("correlated_rule_ids", Text, nullable=True, server_default=text("'[]'")),
                Column("mitre_techniques", Text, nullable=True, server_default=text("'[]'")),
                Column("enrichment", Text, nullable=True, server_default=text("'{}'")),
                Column("ueba", Text, nullable=True, server_default=text("'{}'")),
                Column("ioc_matched", Boolean, nullable=True, server_default=text("FALSE")),
                Column("triage_status", String(32), nullable=True, server_default=text("'new'")),
                Column("assigned_to", String(128), nullable=True),
                Column("triage_notes", Text, nullable=True, server_default=text("'[]'")),
                Column("updated_at", DateTime(timezone=True), nullable=True),
            ],
        }
        for table, columns_to_add in additions.items():
            existing_columns = await connection.run_sync(
                lambda sync_connection, table_name=table: {
                    column["name"] for column in inspect(sync_connection).get_columns(table_name)
                }
            )
            table_name = connection.dialect.identifier_preparer.quote(table)
            for column in columns_to_add:
                if column.name in existing_columns:
                    continue
                compiled_column = str(CreateColumn(column).compile(dialect=connection.dialect))
                if engine.url.get_backend_name() == "sqlite":
                    statement = "ALTER TABLE " + table_name + " ADD COLUMN " + compiled_column
                elif engine.url.get_backend_name() == "postgresql":
                    statement = "ALTER TABLE " + table_name + " ADD COLUMN IF NOT EXISTS " + compiled_column
                else:
                    continue
                await connection.exec_driver_sql(statement)

        for statement in (
            "CREATE INDEX IF NOT EXISTS ix_agents_is_active_last_seen ON agents (is_active, last_seen)",
            "CREATE INDEX IF NOT EXISTS ix_agents_hostname ON agents (hostname)",
            "CREATE INDEX IF NOT EXISTS ix_api_keys_agent_active ON api_keys (agent_id, is_active)",
            "CREATE INDEX IF NOT EXISTS ix_agent_tasks_agent_status_created ON agent_tasks (agent_id, status, created_at)",
            "CREATE INDEX IF NOT EXISTS ix_alerts_timestamp_severity ON alerts (timestamp DESC, severity)",
            "CREATE INDEX IF NOT EXISTS ix_alerts_triage_timestamp ON alerts (triage_status, timestamp DESC)",
            "CREATE INDEX IF NOT EXISTS ix_alerts_open_timestamp_severity ON alerts (timestamp DESC, severity) WHERE triage_status IN ('new', 'investigating')",
            "CREATE INDEX IF NOT EXISTS ix_normalized_events_host_timestamp_desc ON normalized_events (host_name, timestamp DESC)",
            "DROP INDEX IF EXISTS ix_normalized_events_host_timestamp",
        ):
            await connection.exec_driver_sql(statement)

    await backfill_agents()
    async with SessionLocal() as session:
        for row in (await session.scalars(select(ApiKeyRow).where(ApiKeyRow.key_id.is_(None)))).all():
            row.key_id = str(uuid.uuid4())
        await session.commit()


async def backfill_agents() -> None:
    """Create missing registry rows for API key identities."""
    async with SessionLocal() as session:
        rows = (await session.execute(select(ApiKeyRow.agent_id, ApiKeyRow.source_name, func.min(ApiKeyRow.created_at)).group_by(ApiKeyRow.agent_id, ApiKeyRow.source_name).order_by(func.min(ApiKeyRow.created_at)))).all()
        seen: set[str] = set()
        for agent_id, source_name, created_at in rows:
            if agent_id in seen or await session.get(AgentRow, agent_id):
                continue
            seen.add(agent_id)
            session.add(AgentRow(agent_id=agent_id, name=source_name or agent_id, first_seen=created_at, enrollment_method="bootstrap"))
        await session.commit()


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
            row.principal_type = "admin"
            row.source_name = "Environment bootstrap key"
        else:
            session.add(ApiKeyRow(key_hash=digest, agent_id="bootstrap", source_name="Environment bootstrap key", is_active=True, is_admin=True, principal_type="admin"))
        await session.commit()


async def create_api_key_record(agent_id: str, source_name: str, is_admin: bool = False, principal_type: str = "analyst") -> str:
    token = secrets.token_urlsafe(32)
    async with SessionLocal() as session:
        if await session.get(AgentRow, agent_id) is None:
            session.add(AgentRow(agent_id=agent_id, name=source_name, enrollment_method="cli"))
        session.add(ApiKeyRow(key_hash=hash_api_key(token), agent_id=agent_id, source_name=source_name, is_active=True, is_admin=is_admin, principal_type="admin" if is_admin else principal_type))
        await session.commit()
    return token


async def list_api_keys(agent_id: str | None = None) -> list[ApiKeyRow]:
    statement = select(ApiKeyRow)
    if agent_id:
        statement = statement.where(ApiKeyRow.agent_id == agent_id)
    async with SessionLocal() as session:
        return list((await session.scalars(statement.order_by(ApiKeyRow.created_at, ApiKeyRow.agent_id))).all())


async def revoke_api_keys(agent_id: str, key_id: str | None = None) -> int:
    from sqlalchemy import update
    statement = update(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id, ApiKeyRow.is_active.is_(True))
    if key_id:
        statement = statement.where(ApiKeyRow.key_id == key_id)
    async with SessionLocal() as session:
        result = await session.execute(statement.values(is_active=False))
        await session.commit()
        return int(result.rowcount or 0)


async def rotate_api_key(agent_id: str) -> str:
    token = secrets.token_urlsafe(32)
    async with SessionLocal() as session:
        async with session.begin():
            agent = await session.get(AgentRow, agent_id)
            if agent is None:
                raise ValueError(f"Agent {agent_id!r} was not found")
            if not agent.is_active:
                raise ValueError(f"Agent {agent_id!r} is inactive")
            keys = list((await session.scalars(select(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id).order_by(ApiKeyRow.created_at.desc()))).all())
            prior = keys[0] if keys else None
            for row in keys:
                if row.is_active:
                    row.is_active = False
            session.add(ApiKeyRow(key_hash=hash_api_key(token), agent_id=agent_id, source_name=prior.source_name if prior else agent.name, is_admin=prior.is_admin if prior else False, principal_type=prior.principal_type if prior else "collector", is_active=True))
    return token


async def create_agent_record(*, agent_id: str, name: str, hostname: str | None = None, os_name: str | None = None, os_version: str | None = None, agent_version: str | None = None, architecture: str | None = None, groups: list[str] | None = None, labels: dict[str, str] | None = None, notes: str | None = None, enrollment_method: str = "cli", issue_key: bool = False) -> tuple[AgentRow, str | None]:
    token = secrets.token_urlsafe(32) if issue_key else None
    async with SessionLocal() as session:
        async with session.begin():
            if await session.get(AgentRow, agent_id) is not None:
                raise ValueError(f"Agent {agent_id!r} already exists")
            row = AgentRow(agent_id=agent_id, name=name, hostname=hostname, os=os_name, os_version=os_version, agent_version=agent_version, architecture=architecture, groups=json.dumps(groups or []), labels=json.dumps(labels or {}), notes=notes, enrollment_method=enrollment_method)
            session.add(row)
            await session.flush()
            if token:
                session.add(ApiKeyRow(key_hash=hash_api_key(token), agent_id=agent_id, source_name=name, is_active=True, is_admin=False, principal_type="collector"))
        return row, token


async def update_agent_record(agent_id: str, values: dict[str, Any]) -> AgentRow | None:
    async with SessionLocal() as session:
        async with session.begin():
            row = await session.get(AgentRow, agent_id)
            if row is None:
                return None
            for field, value in values.items():
                if field == "groups":
                    row.groups = json.dumps(value)
                elif field == "labels":
                    row.labels = json.dumps(value)
                else:
                    setattr(row, field, value)
            row.updated_at = datetime.now(timezone.utc)
        return row


async def remove_agent_record(agent_id: str) -> AgentRow | None:
    async with SessionLocal() as session:
        async with session.begin():
            row = await session.get(AgentRow, agent_id)
            if row is None:
                return None
            row.is_active = False
            row.updated_at = datetime.now(timezone.utc)
            from sqlalchemy import update
            await session.execute(update(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id).values(is_active=False))
        return row


async def touch_agent_record(agent_id: str, inventory: dict[str, Any] | None = None, *, seen_at: datetime | None = None) -> AgentRow | None:
    now = seen_at or datetime.now(timezone.utc)
    inventory = inventory or {}
    async with SessionLocal() as session:
        async with session.begin():
            row = await session.get(AgentRow, agent_id)
            if row is None:
                return None
            row.last_seen = now
            if row.first_seen is None:
                row.first_seen = now
            for field in ("hostname", "os", "os_version", "agent_version", "architecture"):
                if inventory.get(field) is not None:
                    setattr(row, field, inventory[field])
            row.updated_at = now
        return row


async def update_agent_heartbeat(agent_id: str, hostname: str | None = None, inventory: dict[str, Any] | None = None) -> None:
    now = datetime.now(timezone.utc)
    inventory = inventory or {}
    if hostname and inventory.get("hostname") is None:
        inventory["hostname"] = hostname
    async with SessionLocal() as session:
        row = await session.get(AgentRow, agent_id)
        if row is None:
            key = await session.scalar(select(ApiKeyRow).where(ApiKeyRow.agent_id == agent_id).order_by(ApiKeyRow.created_at))
            row = AgentRow(agent_id=agent_id, name=key.source_name if key else agent_id, enrollment_method="bootstrap")
            session.add(row)
        row.last_seen = now
        if row.first_seen is None:
            row.first_seen = now
        for field in ("hostname", "os", "os_version", "agent_version", "architecture"):
            if inventory.get(field) is not None:
                setattr(row, field, inventory[field])
        row.updated_at = now
        await session.commit()


async def get_api_key(value: str) -> ApiKeyRow | None:
    async with SessionLocal() as session:
        row = await session.get(ApiKeyRow, hash_api_key(value))
        if row and row.is_active:
            agent = await session.get(AgentRow, row.agent_id)
            if agent is not None and not agent.is_active:
                return None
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
    row = {"event_id": event.event_id, "agent_id": event.labels.get("ingest.agent_id"), "timestamp": event.timestamp, "source_ip": event.source.ip, "destination_ip": event.destination.ip, "destination_port": event.destination.port, "http_path": event.http.path, "http_status_code": event.http.status_code, "process_command_line": event.process.command_line, "host_name": event.host.name, "user_name": event.user.name, "event_category": event.event_category, "event_outcome": event.event_outcome, "mitre_tactic": event.mitre_tactic, "mitre_technique": event.mitre_technique, "rule_uuid": event.rule_uuid, "references": json.dumps(event.references), "event_payload": json.dumps(payload, separators=(",", ":"), default=str), "raw_log": payload["raw_log"]}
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
        suppression = await session.scalar(select(AlertSuppressionRow).where(
            AlertSuppressionRow.rule_id == alert.rule_id,
            (AlertSuppressionRow.source_ip.is_(None) | (AlertSuppressionRow.source_ip == alert.source_ip)),
            (AlertSuppressionRow.host_name.is_(None) | (AlertSuppressionRow.host_name == alert.host_name)),
            (AlertSuppressionRow.expires_at.is_(None) | (AlertSuppressionRow.expires_at > datetime.now(timezone.utc))),
        ).limit(1))
        if suppression:
            return
        row = await session.get(AlertRow, alert.alert_id)
        if row is None:
            row = AlertRow(**{**alert.model_dump(exclude={"matched_events", "response", "references", "correlated_rule_ids", "mitre_techniques", "enrichment", "ueba", "triage_notes", "updated_at"}), "references": json.dumps(alert.references), "correlated_rule_ids": json.dumps(alert.correlated_rule_ids), "mitre_techniques": json.dumps(alert.mitre_techniques), "matched_events": json.dumps(alert.matched_events), "response": json.dumps(alert.response) if alert.response else None, "enrichment": json.dumps(alert.enrichment), "ueba": json.dumps(alert.ueba), "triage_notes": json.dumps(alert.triage_notes)})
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
    return Alert(alert_id=row.alert_id, timestamp=row.timestamp, rule_id=row.rule_id, rule_number=row.rule_number, detected_tool=row.detected_tool or "unknown/native-shell", rule_uuid=row.rule_uuid, references=json.loads(row.references or "[]"), correlated_rule_ids=json.loads(row.correlated_rule_ids or "[]"), mitre_techniques=json.loads(row.mitre_techniques or "[]"), rule_name=row.rule_name, severity=row.severity, description=row.description, mitre_tactic=row.mitre_tactic, mitre_technique=row.mitre_technique, matched_events=json.loads(row.matched_events), source_ip=row.source_ip, host_name=row.host_name, user_name=row.user_name, status=row.status, response=json.loads(row.response) if row.response else None, enrichment=json.loads(row.enrichment or "{}"), ueba=json.loads(row.ueba or "{}"), ioc_matched=bool(row.ioc_matched), triage_status=row.triage_status or "new", assigned_to=row.assigned_to, triage_notes=json.loads(row.triage_notes or "[]"), updated_at=row.updated_at)


async def list_alerts(limit: int = 100, mitre_tactic: str | None = None, rule_id: str | None = None, mitre_technique: str | None = None, triage_status: str | None = None, assigned_to: str | None = None) -> list[Alert]:
    statement = select(AlertRow)
    if mitre_tactic: statement = statement.where(AlertRow.mitre_tactic == mitre_tactic)
    if rule_id: statement = statement.where(AlertRow.rule_id == rule_id)
    if mitre_technique: statement = statement.where(AlertRow.mitre_technique == mitre_technique)
    if triage_status: statement = statement.where(AlertRow.triage_status == triage_status)
    if assigned_to: statement = statement.where(AlertRow.assigned_to == assigned_to)
    async with SessionLocal() as session:
        rows = (await session.scalars(statement.order_by(AlertRow.timestamp.desc()).limit(limit))).all()
        return [_alert_model(row) for row in rows]


async def search_events(*, start: datetime | None = None, end: datetime | None = None, source_ip: str | None = None, host_name: str | None = None, user_name: str | None = None, event_category: str | None = None, event_outcome: str | None = None, destination_port: int | None = None, http_path: str | None = None, query: str | None = None, agent_id: str | None = None, limit: int = 100, offset: int = 0) -> list[SecurityEvent]:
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
    if agent_id:
        statement = statement.where(NormalizedEventRow.agent_id == agent_id)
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


async def prune_events(retention_days: int, batch_size: int = 1000) -> int:
    if retention_days < 1:
        raise ValueError("retention_days must be a positive integer")
    if batch_size < 1:
        raise ValueError("batch_size must be a positive integer")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    total_pruned = 0
    async with SessionLocal() as session:
        while True:
            stale_ids = list((await session.scalars(
                select(NormalizedEventRow.event_id)
                .where(NormalizedEventRow.timestamp < cutoff)
                .order_by(NormalizedEventRow.timestamp)
                .limit(batch_size)
            )).all())
            if not stale_ids:
                break
            await session.execute(delete(AlertEventRow).where(AlertEventRow.event_id.in_(stale_ids)))
            result = await session.execute(delete(NormalizedEventRow).where(NormalizedEventRow.event_id.in_(stale_ids)))
            await session.commit()
            total_pruned += int(result.rowcount or 0)
    return total_pruned
