from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Any

from redis.exceptions import ResponseError

from app.alerts.store import persist_events, save_alert
from app.enrichment.ip_tracker import enrich_event
from app.engine.correlator import Correlator
from app.normalizer.decoders import decode_event
from app.schemas.events import Alert, SecurityEvent

logger = logging.getLogger("siem.streams")
RAW_EVENT_STREAM = "stream:raw_events"
ALERT_STREAM = "stream:alerts_outbox"
DEAD_LETTER_STREAM = "stream:dlq"
RAW_GROUP = "siem-workers"
ALERT_GROUP = "siem-alert-writers"
MAX_BATCH = 50
CLAIM_IDLE_MS = 30_000


async def ensure_consumer_group(redis_client: Any, stream: str, group: str) -> None:
    try:
        await redis_client.xgroup_create(stream, group, id="0-0", mkstream=True)
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


async def initialize_streams(redis_client: Any) -> None:
    await ensure_consumer_group(redis_client, RAW_EVENT_STREAM, RAW_GROUP)
    await ensure_consumer_group(redis_client, ALERT_STREAM, ALERT_GROUP)


async def claim_stale(redis_client: Any, stream: str, group: str, consumer: str, count: int = MAX_BATCH) -> list[tuple[str, dict[str, str]]]:
    pending = await redis_client.xpending_range(stream, group, min="-", max="+", count=count)
    stale = []
    for item in pending:
        idle = int(item.get("time_since_delivered", 0))
        message_id = item.get("message_id")
        if idle >= CLAIM_IDLE_MS and message_id:
            stale.append(message_id)
    if not stale:
        return []
    return await redis_client.xclaim(stream, group, consumer, CLAIM_IDLE_MS, stale)


async def _read_batch(redis_client: Any, stream: str, group: str, consumer: str) -> list[tuple[str, dict[str, str]]]:
    claimed = await claim_stale(redis_client, stream, group, consumer)
    if claimed:
        return claimed
    rows = await redis_client.xreadgroup(group, consumer, {stream: ">"}, count=MAX_BATCH, block=5000)
    return rows[0][1] if rows else []


async def _dead_letter(redis_client: Any, stream_id: str, fields: dict[str, Any], error: str) -> None:
    await redis_client.xadd(DEAD_LETTER_STREAM, {"source_stream": RAW_EVENT_STREAM, "source_id": stream_id, "payload": str(fields.get("payload", "")), "error": error})
    await redis_client.xack(RAW_EVENT_STREAM, RAW_GROUP, stream_id)
    await redis_client.xdel(RAW_EVENT_STREAM, stream_id)


def _normalize(fields: dict[str, Any], stream_id: str) -> SecurityEvent:
    raw_envelope = fields.get("payload")
    if not raw_envelope:
        raise ValueError("Stream record has no payload field")
    if isinstance(raw_envelope, bytes):
        raw_envelope = raw_envelope.decode("utf-8")
    envelope = json.loads(raw_envelope)
    if not isinstance(envelope, dict) or "raw" not in envelope:
        raise ValueError("Stream payload must be an envelope containing raw telemetry")
    raw = envelope["raw"]
    if not isinstance(raw, (str, bytes, dict)):
        raise ValueError("Raw telemetry must be a string, bytes, or JSON object")
    event = decode_event(raw)
    source = raw
    if isinstance(source, bytes):
        source = source.decode("utf-8", errors="replace")
    if isinstance(source, str):
        try:
            source = json.loads(source)
        except json.JSONDecodeError:
            source = {}
    if not isinstance(source, dict) or not (source.get("event_id") or source.get("id")):
        event.event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"siem-stream:{stream_id}"))
    labels = dict(event.labels)
    for key in ("agent_id", "source_name", "transport", "peer_ip"):
        if envelope.get(key) is not None:
            labels[f"ingest.{key}"] = envelope[key]
    event.labels = labels
    return event


async def run_raw_worker(redis_client: Any, correlator: Correlator, worker_name: str | None = None) -> None:
    consumer = worker_name or f"raw-{uuid.uuid4().hex}"
    while True:
        try:
            messages = await _read_batch(redis_client, RAW_EVENT_STREAM, RAW_GROUP, consumer)
            if not messages:
                continue
            normalized: dict[str, SecurityEvent] = {}
            malformed: dict[str, tuple[dict[str, Any], str]] = {}
            for stream_id, fields in messages:
                try:
                    normalized[stream_id] = _normalize(fields, stream_id)
                except Exception as exc:
                    malformed[stream_id] = (fields, str(exc))
            for event in normalized.values():
                try:
                    await enrich_event(event, redis_client)
                except Exception:
                    # Enrichment is passive and fail-open; malformed/temporary cache data
                    # must not interrupt ingestion or detection.
                    logger.exception("IP enrichment failed for event %s", event.event_id)
            for stream_id, (fields, error) in malformed.items():
                try:
                    await _dead_letter(redis_client, stream_id, fields, error)
                except Exception:
                    logger.exception("Failed to move malformed event %s to the dead-letter stream", stream_id)
            if normalized:
                try:
                    await persist_events(list(normalized.values()))
                except Exception:
                    logger.exception("Failed to persist normalized batch; leaving stream records pending")
                    await asyncio.sleep(1)
                    continue
            for stream_id, event in normalized.items():
                try:
                    await correlator.evaluate(event)
                    await redis_client.xack(RAW_EVENT_STREAM, RAW_GROUP, stream_id)
                    await redis_client.xdel(RAW_EVENT_STREAM, stream_id)
                except Exception:
                    logger.exception("Failed processing event %s; it remains pending for recovery", stream_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Raw event stream worker loop failed")
            await asyncio.sleep(1)


async def run_alert_worker(redis_client: Any, worker_name: str | None = None) -> None:
    consumer = worker_name or f"alert-{uuid.uuid4().hex}"
    while True:
        try:
            messages = await _read_batch(redis_client, ALERT_STREAM, ALERT_GROUP, consumer)
            for stream_id, fields in messages:
                try:
                    alert = Alert.model_validate_json(fields.get("payload", ""))
                    await save_alert(alert)
                    await redis_client.publish("siem:active-response", json.dumps(alert.response or {}))
                    await redis_client.xack(ALERT_STREAM, ALERT_GROUP, stream_id)
                    await redis_client.xdel(ALERT_STREAM, stream_id)
                except Exception as exc:
                    logger.exception("Failed persisting alert stream record %s", stream_id)
                    if isinstance(exc, (ValueError, TypeError)):
                        try:
                            await redis_client.xadd(DEAD_LETTER_STREAM, {"source_stream": ALERT_STREAM, "source_id": stream_id, "payload": str(fields.get("payload", "")), "error": str(exc)})
                            await redis_client.xack(ALERT_STREAM, ALERT_GROUP, stream_id)
                            await redis_client.xdel(ALERT_STREAM, stream_id)
                        except Exception:
                            logger.exception("Failed to move malformed alert to the dead-letter stream")
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Alert stream worker loop failed")
            await asyncio.sleep(1)
