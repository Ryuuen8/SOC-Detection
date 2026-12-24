from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote


@dataclass
class ApiResponse:
    status: int
    headers: Any
    body: Any


class ApiClient:
    def __init__(self, base_url: str, agent_id: str, api_key: str, timeout: float = 10):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.encoded_agent_id = quote(agent_id, safe="")
        self.api_key = api_key
        self.timeout = timeout
        self.config_etag: str | None = None
        self.config: dict[str, Any] = {}

    def request(self, method: str, path: str, payload: Any = None, extra_headers: dict[str, str] | None = None) -> ApiResponse:
        headers = {"X-API-Key": self.api_key, "Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        headers.update(extra_headers or {})
        data = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else None
        request = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            response = urllib.request.urlopen(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read()
            try:
                body = json.loads(raw.decode("utf-8")) if raw else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                body = None
            return ApiResponse(response.status, response.headers, body)

    def ingest(self, events: list[dict[str, Any]]) -> int:
        response = self.request("POST", "/api/v1/ingest", events)
        return response.status

    def heartbeat(self, inventory: dict[str, str]) -> ApiResponse:
        return self.request("POST", f"/api/v1/agents/{self.encoded_agent_id}/heartbeat", inventory)

    def sync_config(self) -> dict[str, Any] | None:
        headers = {"If-None-Match": f'"{self.config_etag}"'} if self.config_etag else {}
        response = self.request("GET", f"/api/v1/agents/{self.encoded_agent_id}/config", extra_headers=headers)
        if response.status == 304:
            return None
        if response.status != 200 or not isinstance(response.body, dict):
            raise RuntimeError(f"Configuration request failed with HTTP {response.status}")
        etag = response.body.get("etag") or response.headers.get("ETag", "").strip('"')
        if etag and etag == self.config_etag:
            return None
        self.config_etag = etag
        self.config = response.body.get("config") or {}
        return self.config

    def pending_actions(self) -> list[dict[str, Any]]:
        response = self.request("GET", f"/api/v1/agents/{self.encoded_agent_id}/actions/pending")
        if response.status != 200 or not isinstance(response.body, list):
            raise RuntimeError(f"Pending actions request failed with HTTP {response.status}")
        return response.body

    def acknowledge(self, task_id: str, status: str, result_message: str) -> ApiResponse:
        return self.request(
            "POST",
            f"/api/v1/agents/{self.encoded_agent_id}/actions/{quote(task_id, safe='')}/ack",
            {"status": status, "result_message": result_message[:4000]},
        )
