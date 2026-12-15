from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    agent_id: str | None
    source_name: str
    is_admin: bool
    key_hash: str
    scopes: frozenset[str] = frozenset()
    principal_type: str = "analyst"
    username: str | None = None
    email: str | None = None
    roles: tuple[str, ...] = ()
