from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AgentConfig:
    api_url: str
    agent_id: str
    api_key: str
    heartbeat_interval: int = 60
    buffer_db_path: str = "/var/lib/signalscope-agent/buffer.sqlite3"
    allow_active_response: bool = False


def _read_config_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except FileNotFoundError:
        return {}
    section = data.get("agent", data)
    if not isinstance(section, dict):
        raise ValueError(f"{path} must contain an [agent] table")
    return section


def load_config(
    environ: dict[str, str] | None = None,
    config_path: str | Path = "/etc/signalscope/agent.toml",
) -> AgentConfig:
    env = os.environ if environ is None else environ
    values = _read_config_file(Path(config_path))

    def get(env_name: str, file_name: str, default: Any = None) -> Any:
        return env.get(env_name, values.get(file_name, default))

    api_url = str(get("SIGNAL_API_URL", "signal_api_url", "")).rstrip("/")
    agent_id = str(get("AGENT_ID", "agent_id", "")).strip()
    api_key = str(get("AGENT_API_KEY", "agent_api_key", "")).strip()
    if not api_url or not agent_id or not api_key:
        raise ValueError("SIGNAL_API_URL, AGENT_ID, and AGENT_API_KEY are required")
    if not api_url.startswith(("http://", "https://")):
        raise ValueError("SIGNAL_API_URL must use http:// or https://")

    try:
        heartbeat_interval = int(get("HEARTBEAT_INTERVAL", "heartbeat_interval", 60))
    except (TypeError, ValueError) as exc:
        raise ValueError("HEARTBEAT_INTERVAL must be an integer") from exc
    if heartbeat_interval < 5:
        raise ValueError("HEARTBEAT_INTERVAL must be at least 5 seconds")

    allow_active = str(get("ALLOW_ACTIVE_RESPONSE", "allow_active_response", "false")).strip().lower()
    return AgentConfig(
        api_url=api_url,
        agent_id=agent_id,
        api_key=api_key,
        heartbeat_interval=heartbeat_interval,
        buffer_db_path=str(get("BUFFER_DB_PATH", "buffer_db_path", "/var/lib/signalscope-agent/buffer.sqlite3")),
        allow_active_response=allow_active in {"1", "true", "yes", "on"},
    )
