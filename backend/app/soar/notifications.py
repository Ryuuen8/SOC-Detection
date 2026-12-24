from __future__ import annotations

import logging
import os
from typing import Any
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger("siem.soar.notifications")


async def send_webhook(payload: dict[str, Any]) -> dict[str, Any]:
    url = os.getenv("SOAR_WEBHOOK_URL")
    if not url:
        logger.info("SOAR webhook is not configured; notification retained as dry-run: %s", payload)
        return {"sent": False, "dry_run": True, "reason": "SOAR_WEBHOOK_URL is not configured"}
    try:
        parsed = urlsplit(url)
        valid = parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname) and parsed.username is None and parsed.password is None
        parsed.port
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("SOAR_WEBHOOK_URL must be an absolute http(s) URL without embedded credentials")
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.post(url, json=payload)
        response.raise_for_status()
    return {"sent": True, "status_code": response.status_code}
