from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


def _validated_feed_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        valid = parsed.scheme.lower() == "https" and bool(parsed.hostname) and parsed.username is None and parsed.password is None
        parsed.port
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Remote IOC feeds must use an absolute HTTPS URL without embedded credentials")
    return value


def _metadata(ip: str, *, feed: str, threat_type: str = "malicious", malware_family: str | None = None, confidence: int | None = None, tags: list[str] | None = None) -> dict[str, Any]:
    return {"ip": str(ipaddress.ip_address(ip)), "feed": feed, "threat_type": threat_type, "malware_family": malware_family,
            "confidence": confidence, "tags": tags or [], "added_at": datetime.now(timezone.utc).isoformat()}


async def add_ioc(redis_client: Any, ip: str, *, feed: str, threat_type: str, malware_family: str | None = None,
                  confidence: int | None = None, tags: list[str] | None = None) -> dict[str, Any]:
    item = _metadata(ip, feed=feed, threat_type=threat_type, malware_family=malware_family, confidence=confidence, tags=tags)
    await redis_client.set(f"ioc:ip:{item['ip']}", json.dumps(item, separators=(",", ":")))
    return item


async def delete_ioc(redis_client: Any, ip: str) -> bool:
    normalized = str(ipaddress.ip_address(ip))
    return bool(await redis_client.delete(f"ioc:ip:{normalized}"))


async def list_iocs(redis_client: Any, *, search: str = "", limit: int = 100, offset: int = 0) -> dict[str, Any]:
    matches = []
    needle = search.casefold()
    async for key in redis_client.scan_iter(match="ioc:ip:*"):
        if isinstance(key, bytes):
            key = key.decode("utf-8")
        value = await redis_client.get(key)
        if not value:
            continue
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        try:
            item = json.loads(value)
        except json.JSONDecodeError:
            continue
        if not needle or needle in json.dumps(item).casefold():
            matches.append(item)
    matches.sort(key=lambda item: item.get("ip", ""))
    return {"items": matches[offset:offset + limit], "total": len(matches), "limit": limit, "offset": offset}


def _parse_custom_file(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8-sig", newline="") as stream:
        content = stream.read()
    if path.lower().endswith(".json"):
        data = json.loads(content)
        if isinstance(data, dict):
            data = data.get("iocs", data.get("data", [data]))
        if not isinstance(data, list):
            raise ValueError("Custom IOC JSON must be a list or contain an iocs array")
        return [item for item in data if isinstance(item, dict)]
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames:
        raise ValueError("Custom IOC CSV must have a header row")
    return list(reader)


def _first(row: dict[str, Any], *names: str) -> Any:
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    return next((lowered[name] for name in names if lowered.get(name) not in (None, "")), None)


def _normalize_feed_item(row: dict[str, Any], source: str) -> dict[str, Any] | None:
    raw_ip = _first(row, "ip", "ioc", "ip_address")
    if not raw_ip:
        return None
    raw_ip = str(raw_ip).strip()
    if raw_ip.count(":") == 1 and "." in raw_ip:
        raw_ip = raw_ip.rsplit(":", 1)[0]
    try:
        ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return None
    confidence = _first(row, "confidence", "confidence_level")
    try:
        confidence = int(confidence) if confidence is not None else None
    except (ValueError, TypeError):
        confidence = None
    raw_tags = _first(row, "tags", "tag") or []
    tags = [tag.strip() for tag in raw_tags.split(",")] if isinstance(raw_tags, str) else list(raw_tags)
    default_type = "botnet_cc" if source == "feodo" else "malicious"
    feed_name = str(_first(row, "feed") or source)
    return _metadata(ip, feed=feed_name, threat_type=str(_first(row, "threat_type") or default_type),
                     malware_family=_first(row, "malware", "malware_family"), confidence=confidence, tags=tags)


async def import_rows(redis_client: Any, rows: list[dict[str, Any]], source: str) -> int:
    count = 0
    for row in rows:
        item = _normalize_feed_item(row, source)
        if item:
            await redis_client.set(f"ioc:ip:{item['ip']}", json.dumps(item, separators=(",", ":")))
            count += 1
    return count


async def sync_feed(redis_client: Any, source: str, custom_path: str | None = None) -> int:
    if source == "custom":
        path = custom_path or os.getenv("CUSTOM_IOC_FEED_PATH")
        if not path:
            raise ValueError("Set CUSTOM_IOC_FEED_PATH or pass a custom feed path")
        return await import_rows(redis_client, _parse_custom_file(path), "custom")
    async with httpx.AsyncClient(timeout=30, follow_redirects=False) as client:
        if source == "feodo":
            response = await client.get(_validated_feed_url(FEODO_URL))
            response.raise_for_status()
            feed_text = "\n".join(line for line in response.text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
            rows = list(csv.DictReader(io.StringIO(feed_text)))
            return await import_rows(redis_client, rows, "feodo")
        if source == "threatfox":
            auth_key = os.getenv("THREATFOX_AUTH_KEY", "")
            if not auth_key:
                raise ValueError("Set THREATFOX_AUTH_KEY to sync ThreatFox")
            response = await client.post(_validated_feed_url(THREATFOX_URL), headers={"Auth-Key": auth_key}, json={"query": "get_iocs", "days": 7})
            response.raise_for_status()
            payload = response.json()
            if payload.get("query_status") != "ok":
                raise RuntimeError(f"ThreatFox returned status {payload.get('query_status')!r}")
            return await import_rows(redis_client, payload.get("data", []), "threatfox")
    raise ValueError(f"Unsupported IOC feed {source!r}")
