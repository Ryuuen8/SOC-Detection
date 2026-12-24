from __future__ import annotations

import json
import math
import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from app.schemas.events import SecurityEvent

BASELINE_TTL_DAYS = max(1, int(os.getenv("UEBA_BASELINE_TTL_DAYS", "30")))
BASELINE_TTL_SECONDS = BASELINE_TTL_DAYS * 86400
MIN_BASELINE_EVENTS = max(1, int(os.getenv("UEBA_MIN_BASELINE_EVENTS", "10")))
MIN_BUCKETS = max(1, int(os.getenv("UEBA_MIN_BUCKETS", "5")))
RISK_WINDOW_SECONDS = 86400
METRICS = {
    "auth_failures_per_hour": ("user",),
    "outbound_bytes_per_hour": ("host",),
    "process_spawns_per_hour": ("host",),
}

_UPDATE_HOURLY_STATS = """
local target_bucket = tonumber(ARGV[1])
local amount = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local bucket = tonumber(redis.call('HGET', KEYS[1], 'bucket') or '-1')
local count = tonumber(redis.call('HGET', KEYS[1], 'count') or '0')
local n = tonumber(redis.call('HGET', KEYS[1], 'n') or '0')
local mean = tonumber(redis.call('HGET', KEYS[1], 'mean') or '0')
local m2 = tonumber(redis.call('HGET', KEYS[1], 'm2') or '0')
local stale = 0
if bucket == -1 then
  bucket = target_bucket
elseif target_bucket > bucket then
  if count > 0 then
    n = n + 1
    local delta = count - mean
    mean = mean + delta / n
    local delta2 = count - mean
    m2 = m2 + delta * delta2
  end
  bucket = target_bucket
  count = 0
elseif target_bucket < bucket then
  stale = 1
end
if stale == 0 then
  count = count + amount
  redis.call('HSET', KEYS[1], 'bucket', bucket, 'count', count, 'n', n, 'mean', mean, 'm2', m2)
  redis.call('EXPIRE', KEYS[1], ttl)
end
return {count, mean, m2, n, stale}
"""


def _encoded(value: str) -> str:
    return quote(value, safe="")


def entity_key(entity_type: str, entity_id: str) -> str:
    return f"{entity_type}:{_encoded(entity_id)}"


def stats_key(metric: str, entity_type: str, entity_id: str) -> str:
    return f"ueba:stats:{metric}:{entity_key(entity_type, entity_id)}"


def _event_count_key(entity_type: str, entity_id: str) -> str:
    return f"ueba:events:{entity_key(entity_type, entity_id)}"


def _learning_key(entity_type: str, entity_id: str) -> str:
    return f"ueba:learning_complete:{entity_key(entity_type, entity_id)}"


def risk_key(entity_type: str, entity_id: str) -> str:
    return f"ueba:risk:{entity_key(entity_type, entity_id)}"


def _history_key(entity_type: str, entity_id: str) -> str:
    return f"ueba:history:{entity_key(entity_type, entity_id)}"


def _text(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


async def baseline_status(redis_client: Any, entity_type: str, entity_id: str) -> tuple[str, int]:
    count = int(await redis_client.get(_event_count_key(entity_type, entity_id)) or 0)
    complete = await redis_client.get(_learning_key(entity_type, entity_id))
    return ("active" if count >= MIN_BASELINE_EVENTS or complete else "learning", count)


async def risk_score(redis_client: Any, entity_type: str, entity_id: str, now: float | None = None) -> int:
    timestamp = now if now is not None else datetime.now(timezone.utc).timestamp()
    members = await redis_client.zrangebyscore(risk_key(entity_type, entity_id), timestamp - RISK_WINDOW_SECONDS, timestamp)
    score = sum(int(_text(member).rsplit("|", 1)[-1]) for member in members)
    return min(100, score)


async def record_risk(
    redis_client: Any,
    entity_type: str,
    entity_id: str,
    signal_id: str,
    weight: int,
    now: float,
) -> int:
    key = risk_key(entity_type, entity_id)
    member = f"{signal_id}|{weight}"
    entity_set = f"ueba:entities:{entity_type}"
    pipeline = redis_client.pipeline(transaction=False)
    pipeline.zadd(key, {member: now})
    pipeline.zremrangebyscore(key, "-inf", now - RISK_WINDOW_SECONDS)
    pipeline.expire(key, RISK_WINDOW_SECONDS + 60)
    pipeline.sadd(entity_set, entity_id)
    pipeline.expire(entity_set, BASELINE_TTL_SECONDS)
    pipeline.zrangebyscore(key, now - RISK_WINDOW_SECONDS, now)
    results = await pipeline.execute()
    score = sum(int(_text(item).rsplit("|", 1)[-1]) for item in results[-1])
    return min(100, score)


async def _record_explanation(redis_client: Any, entity_type: str, entity_id: str, entry: dict[str, Any]) -> None:
    key = _history_key(entity_type, entity_id)
    pipeline = redis_client.pipeline(transaction=False)
    pipeline.lpush(key, json.dumps(entry, separators=(",", ":")))
    pipeline.ltrim(key, 0, 99)
    pipeline.expire(key, BASELINE_TTL_SECONDS)
    await pipeline.execute()


async def _add_rarity(
    redis_client: Any,
    event: SecurityEvent,
    entity_id: str,
    metric_key: str,
    observed: str,
    label: str,
    seen_key: str,
    now: float,
) -> None:
    was_seen = bool(await redis_client.sismember(seen_key, observed))
    if not was_seen:
        explanation = f"User '{entity_id}' has never authenticated to {label} '{observed}' in baseline window"
        ueba = event.ueba
        ueba["is_rare"] = True
        ueba["anomaly_type"] = "first_time_seen"
        ueba["explanation"] = explanation
        explanations = ueba.setdefault("explanations", [])
        if explanation not in explanations:
            explanations.append(explanation)
        weight = 12
        score = await record_risk(redis_client, "user", entity_id, f"{event.event_id}:first_time_seen:{metric_key}", weight, now)
        ueba["risk_score"] = score
        ueba["risk_entity_type"] = "user"
        ueba["risk_entity_id"] = entity_id
        await _record_explanation(redis_client, "user", entity_id, {
            "timestamp": event.timestamp.isoformat(),
            "anomaly_type": "first_time_seen",
            "explanation": explanation,
            "risk_increment": weight,
            "risk_score": score,
        })
    await redis_client.sadd(seen_key, observed)
    await redis_client.expire(seen_key, BASELINE_TTL_SECONDS)


async def _update_metric(
    redis_client: Any,
    event: SecurityEvent,
    metric: str,
    entity_type: str,
    entity_id: str,
    amount: float,
    now: float,
) -> None:
    if amount <= 0:
        return
    hour = int(event.timestamp.timestamp() // 3600)
    values = await redis_client.eval(
        _UPDATE_HOURLY_STATS,
        1,
        stats_key(metric, entity_type, entity_id),
        hour,
        amount,
        BASELINE_TTL_SECONDS,
    )
    count, mean, m2, samples, stale = (float(value) for value in values)
    if stale or samples < MIN_BUCKETS or samples < 2:
        return
    deviation = math.sqrt(max(0.0, m2 / (samples - 1)))
    if deviation == 0:
        return
    z_score = (count - mean) / deviation
    if abs(z_score) <= 3.0:
        return

    explanation = f"{metric} observed {count:g}, versus baseline mean {mean:.2f} (σ={deviation:.2f}; z={z_score:.2f})"
    ueba = event.ueba
    ueba.update({
        "is_anomaly": True,
        "anomaly_type": "volume_zscore_spike",
        "z_score": round(z_score, 2),
        "baseline_mean": round(mean, 2),
        "baseline_std": round(deviation, 2),
        "observed_value": count,
        "metric": metric,
        "explanation": explanation,
    })
    explanations = ueba.setdefault("explanations", [])
    if explanation not in explanations:
        explanations.append(explanation)
    weight = 18
    score = await record_risk(redis_client, entity_type, entity_id, f"{event.event_id}:volume_zscore:{metric}", weight, now)
    ueba["risk_score"] = score
    ueba["risk_entity_type"] = entity_type
    ueba["risk_entity_id"] = entity_id
    await _record_explanation(redis_client, entity_type, entity_id, {
        "timestamp": event.timestamp.isoformat(),
        "anomaly_type": "volume_zscore_spike",
        "metric": metric,
        "observed_value": count,
        "baseline_mean": round(mean, 2),
        "baseline_std": round(deviation, 2),
        "z_score": round(z_score, 2),
        "explanation": explanation,
        "risk_increment": weight,
        "risk_score": score,
    })


async def analyze_event(redis_client: Any, event: SecurityEvent) -> dict[str, Any]:
    """Update entity baselines and attach any UEBA signal to a normalized event."""
    event.ueba = dict(event.ueba or {})
    now = datetime.now(timezone.utc).timestamp()
    user = event.user.name
    host = event.host.name
    category = event.event_category.lower()

    pipeline = redis_client.pipeline(transaction=False)
    user_count_key = None
    user_count_index = None
    learning_index = None
    if user:
        pipeline.sadd("ueba:entities:user", user)
        pipeline.expire("ueba:entities:user", BASELINE_TTL_SECONDS)
    if host:
        pipeline.sadd("ueba:entities:host", host)
        pipeline.expire("ueba:entities:host", BASELINE_TTL_SECONDS)
        host_count_key = _event_count_key("host", host)
        pipeline.incr(host_count_key)
        pipeline.expire(host_count_key, BASELINE_TTL_SECONDS)

    if category in {"authentication", "auth"} and user:
        count_key = _event_count_key("user", user)
        user_count_key = count_key
        user_count_index = len(pipeline)
        pipeline.incr(count_key)
        pipeline.expire(count_key, BASELINE_TTL_SECONDS)
        learning_index = len(pipeline)
        pipeline.get(_learning_key("user", user))
    results = await pipeline.execute()
    mature = False
    if user_count_key and user_count_index is not None and learning_index is not None:
        prior_count = int(results[user_count_index])
        mature = prior_count > MIN_BASELINE_EVENTS or bool(results[learning_index])
        if event.event_outcome == "success":
            if mature and event.source.ip:
                await _add_rarity(
                    redis_client, event, user, "user_ips", event.source.ip,
                    "source IP", f"ueba:seen:user_ips:{_encoded(user)}", now,
                )
            elif event.source.ip:
                key = f"ueba:seen:user_ips:{_encoded(user)}"
                await redis_client.sadd(key, event.source.ip)
                await redis_client.expire(key, BASELINE_TTL_SECONDS)
            if mature and host:
                await _add_rarity(
                    redis_client, event, user, "user_hosts", host,
                    "host", f"ueba:seen:user_hosts:{_encoded(user)}", now,
                )
            elif host:
                key = f"ueba:seen:user_hosts:{_encoded(user)}"
                await redis_client.sadd(key, host)
                await redis_client.expire(key, BASELINE_TTL_SECONDS)

        if event.event_outcome == "failure":
            await _update_metric(redis_client, event, "auth_failures_per_hour", "user", user, 1, now)

    if host and category in {"process", "process_creation"} and (
        event.process.name or event.process.executable or event.process.command_line
    ):
        process = event.process.executable or event.process.name or event.process.command_line
        process_key = f"ueba:seen:host_procs:{_encoded(host)}"
        await redis_client.sadd(process_key, process)
        await redis_client.expire(process_key, BASELINE_TTL_SECONDS)
        await _update_metric(redis_client, event, "process_spawns_per_hour", "host", host, 1, now)

    if host:
        sent = event.network.bytes_sent
        amount = sent if sent is not None else event.network.bytes
        if amount is not None:
            await _update_metric(redis_client, event, "outbound_bytes_per_hour", "host", host, amount, now)

    return event.ueba


async def record_alert_risk(redis_client: Any, alert: Any, now: float | None = None) -> dict[str, int]:
    timestamp = now if now is not None else datetime.now(timezone.utc).timestamp()
    scores: dict[str, int] = {}
    signal_id = f"{alert.matched_events[0] if alert.matched_events else alert.alert_id}:alert:{alert.rule_id}"
    for entity_type, entity_id in (("user", alert.user_name), ("host", alert.host_name)):
        if not entity_id:
            continue
        scores[entity_type] = await record_risk(redis_client, entity_type, entity_id, signal_id, 8, timestamp)
        await _record_explanation(redis_client, entity_type, entity_id, {
            "timestamp": alert.timestamp.isoformat(),
            "event_id": alert.matched_events[0] if alert.matched_events else alert.alert_id,
            "rule_id": alert.rule_id,
            "anomaly_type": "mitre_alert",
            "explanation": alert.rule_name,
            "risk_increment": 8,
            "risk_score": scores[entity_type],
        })
    return scores


async def rollback_alert_risk(redis_client: Any, alert: Any) -> None:
    signal_id = f"{alert.matched_events[0] if alert.matched_events else alert.alert_id}:alert:{alert.rule_id}"
    for entity_type, entity_id in (("user", alert.user_name), ("host", alert.host_name)):
        if entity_id:
            await redis_client.zrem(risk_key(entity_type, entity_id), f"{signal_id}|8")
            key = _history_key(entity_type, entity_id)
            rows = await redis_client.lrange(key, 0, -1)
            retained = []
            for row in rows:
                try:
                    entry = json.loads(_text(row))
                except json.JSONDecodeError:
                    retained.append(row)
                    continue
                if entry.get("event_id") != (alert.matched_events[0] if alert.matched_events else alert.alert_id) or entry.get("rule_id") != alert.rule_id:
                    retained.append(row)
            if len(retained) != len(rows):
                await redis_client.delete(key)
                if retained:
                    await redis_client.rpush(key, *retained)
                    await redis_client.expire(key, BASELINE_TTL_SECONDS)


async def _history(redis_client: Any, entity_type: str, entity_id: str) -> list[dict[str, Any]]:
    entries = await redis_client.lrange(_history_key(entity_type, entity_id), 0, 19)
    return [json.loads(_text(entry)) for entry in entries]


async def entity_profile(redis_client: Any, entity_type: str, entity_id: str) -> dict[str, Any]:
    if entity_type not in {"user", "host"}:
        raise ValueError(f"Unsupported UEBA entity type: {entity_type}")
    maturity, count = await baseline_status(redis_client, entity_type, entity_id)
    if entity_type == "user":
        seen_hosts_key = f"ueba:seen:user_hosts:{_encoded(entity_id)}"
        seen_ips_key = f"ueba:seen:user_ips:{_encoded(entity_id)}"
        seen_hosts = sorted(await redis_client.smembers(seen_hosts_key))
        seen_ips = sorted(await redis_client.smembers(seen_ips_key))
        seen_processes: list[str] = []
    else:
        seen_hosts, seen_ips = [], []
        seen_processes = sorted(await redis_client.smembers(f"ueba:seen:host_procs:{_encoded(entity_id)}"))
    stats: dict[str, Any] = {}
    for metric, entity_types in METRICS.items():
        if entity_type not in entity_types:
            continue
        values = await redis_client.hgetall(stats_key(metric, entity_type, entity_id))
        if values:
            normalized = {_text(key): _text(value) for key, value in values.items()}
            n = int(float(normalized.get("n", 0)))
            m2 = float(normalized.get("m2", 0))
            stats[metric] = {
                "sample_count": n,
                "mean": float(normalized.get("mean", 0)),
                "std": math.sqrt(max(0, m2 / (n - 1))) if n > 1 else 0.0,
                "current_hour_count": float(normalized.get("count", 0)),
                "bucket": int(float(normalized.get("bucket", 0))),
            }
    return {
        "entity_type": entity_type,
        "entity_id": entity_id,
        "risk_score": await risk_score(redis_client, entity_type, entity_id),
        "baseline_status": maturity,
        "baseline_events": count,
        "seen_hosts": seen_hosts,
        "seen_ips": seen_ips,
        "seen_processes": seen_processes,
        "stats": stats,
        "recent_anomalies": await _history(redis_client, entity_type, entity_id),
    }


async def top_risk_entities(redis_client: Any, limit: int = 10) -> dict[str, list[dict[str, Any]]]:
    results: dict[str, list[dict[str, Any]]] = {}
    for entity_type in ("user", "host"):
        entities = await redis_client.smembers(f"ueba:entities:{entity_type}")
        rows = []
        for value in entities:
            entity_id = _text(value)
            profile = await entity_profile(redis_client, entity_type, entity_id)
            if profile["risk_score"]:
                rows.append({
                    "entity_type": entity_type,
                    "entity_id": entity_id,
                    "risk_score": profile["risk_score"],
                    "baseline_status": profile["baseline_status"],
                    "recent_anomalies": profile["recent_anomalies"][:5],
                })
        results[entity_type + "s"] = sorted(rows, key=lambda row: row["risk_score"], reverse=True)[:limit]
    return results


async def reset_entity(redis_client: Any, entity_type: str, entity_id: str) -> None:
    if entity_type not in {"user", "host"}:
        raise ValueError(f"Unsupported UEBA entity type: {entity_type}")
    keys = [
        _event_count_key(entity_type, entity_id),
        _learning_key(entity_type, entity_id),
        risk_key(entity_type, entity_id),
        _history_key(entity_type, entity_id),
    ]
    if entity_type == "user":
        keys.extend((
            f"ueba:seen:user_hosts:{_encoded(entity_id)}",
            f"ueba:seen:user_ips:{_encoded(entity_id)}",
        ))
    else:
        keys.append(f"ueba:seen:host_procs:{_encoded(entity_id)}")
    keys.extend(stats_key(metric, entity_type, entity_id) for metric, types in METRICS.items() if entity_type in types)
    await redis_client.delete(*keys)
    await redis_client.srem(f"ueba:entities:{entity_type}", entity_id)
