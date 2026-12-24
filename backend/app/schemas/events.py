from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

FIELD_ALIASES = {
    "event.category": "event_category",
    "event.outcome": "event_outcome",
    "event.action": "event_action",
    "event.code": "event_code",
}


@lru_cache(maxsize=512)
def _field_path_parts(path: str) -> tuple[str, ...]:
    return tuple(FIELD_ALIASES.get(piece, piece) for piece in path.split("."))


class Host(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=100)


class Source(BaseModel):
    ip: str | None = Field(default=None, max_length=64)


class Destination(BaseModel):
    ip: str | None = Field(default=None, max_length=64)
    port: int | None = None


class Network(BaseModel):
    protocol: Literal["tcp", "udp", "icmp", "http"] | None = None
    tcp_flags: str | None = None
    bytes: int | None = None
    bytes_sent: int | None = None


class DNS(BaseModel):
    query_name: str | None = None
    query_type: str | None = None
    response_code: str | None = None

    @property
    def question(self) -> dict[str, str | None]:
        return {"name": self.query_name, "type": self.query_type}


class Http(BaseModel):
    method: str | None = None
    path: str | None = None
    status_code: int | None = None
    user_agent: str | None = None
    request_body: str | None = None


class File(BaseModel):
    path: str | None = None
    name: str | None = None
    extension: str | None = None


class Registry(BaseModel):
    target_object: str | None = None
    details: str | None = None


class Process(BaseModel):
    name: str | None = None
    executable: str | None = None
    command_line: str | None = None
    parent_pid: str | None = None
    target_name: str | None = None
    access_mask: str | None = None
    object_name: str | None = None
    parent_name: str | None = None
    target_image: str | None = None
    granted_access: str | None = None


class Winlog(BaseModel):
    channel: str | None = None
    ticket_encryption_type: str | None = None
    service_name: str | None = None
    share_name: str | None = None
    privileges: list[str] = Field(default_factory=list)


class User(BaseModel):
    name: str | None = Field(default=None, max_length=255)


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="allow")
    event_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=64)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    host: Host = Field(default_factory=Host)
    source: Source = Field(default_factory=Source)
    destination: Destination = Field(default_factory=Destination)
    network: Network = Field(default_factory=Network)
    dns: DNS = Field(default_factory=DNS)
    http: Http = Field(default_factory=Http)
    file: File = Field(default_factory=File)
    registry: Registry = Field(default_factory=Registry)
    process: Process = Field(default_factory=Process)
    winlog: Winlog = Field(default_factory=Winlog)
    user: User = Field(default_factory=User)
    event_category: str = Field(default="authentication", alias="event.category", max_length=100)
    event_outcome: Literal["failure", "success", "unknown", "blocked"] = Field(default="unknown", alias="event.outcome")
    event_action: str | None = Field(default=None, alias="event.action")
    event_code: str | None = Field(default=None, alias="event.code")
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    rule_uuid: str | None = None
    references: list[str] = Field(default_factory=list)
    logon_type: str | None = None
    raw_log: str = ""
    labels: dict[str, Any] = Field(default_factory=dict)
    enrichment: dict[str, Any] = Field(default_factory=dict)
    ueba: dict[str, Any] = Field(default_factory=dict)

    def field_value(self, path: str) -> Any:
        if path in {"registry.target_object", "registry.details"}:
            return getattr(self.registry, path.split(".", 1)[1], None)
        if path == "dns.question.name":
            return self.dns.query_name
        if path == "dns.question.type":
            return self.dns.query_type
        if path in FIELD_ALIASES:
            return getattr(self, FIELD_ALIASES[path], None)
        current: Any = self
        for piece in _field_path_parts(path):
            current = current.get(piece) if isinstance(current, dict) else getattr(current, piece, None)
        return current


class Alert(BaseModel):
    model_config = ConfigDict(extra="allow")
    alert_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    rule_id: str
    rule_number: int | None = None
    rule_uuid: str | None = None
    detected_tool: str = "unknown/native-shell"
    references: list[str] = Field(default_factory=list)
    correlated_rule_ids: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    rule_name: str
    severity: int = Field(ge=1, le=15)
    description: str = ""
    mitre_tactic: str = "Credential Access"
    mitre_technique: str = "T1110"
    matched_events: list[str] = Field(default_factory=list)
    source_ip: str | None = None
    host_name: str | None = None
    user_name: str | None = None
    status: str = "open"
    response: dict[str, Any] | None = None
    enrichment: dict[str, Any] = Field(default_factory=dict)
    ueba: dict[str, Any] = Field(default_factory=dict)
    ioc_matched: bool = False
    triage_status: str = "new"
    assigned_to: str | None = None
    triage_notes: list[dict[str, str]] = Field(default_factory=list)
    updated_at: datetime | None = None

