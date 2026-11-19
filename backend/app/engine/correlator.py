from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from app.engine.registry import DEFAULT_RULES_DIR, RuleRegistry
from app.schemas.events import Alert, SecurityEvent

RULES_PATH = DEFAULT_RULES_DIR
ALERT_OUTBOX = "stream:alerts_outbox"
EMIT_ALERT_SCRIPT = """
local claimed = redis.call('SET', KEYS[1], '1', 'NX', 'EX', ARGV[2])
if not claimed then return 0 end
redis.call('XADD', KEYS[2], '*', 'payload', ARGV[1])
local ids = cjson.decode(ARGV[4])
for _, event_id in ipairs(ids) do
  if KEYS[3] ~= '' then redis.call('SADD', KEYS[3], event_id) end
  if KEYS[4] ~= '' then redis.call('SADD', KEYS[4], event_id) end
end
if KEYS[3] ~= '' then redis.call('EXPIRE', KEYS[3], ARGV[3]) end
if KEYS[4] ~= '' then redis.call('EXPIRE', KEYS[4], ARGV[3]) end
return 1
"""


def load_rules(path: str | Path | None = None) -> list[dict[str, Any]]:
    registry = RuleRegistry(path)
    return [rule.model_dump() for rule in registry._read_files()]


class Correlator:
    def __init__(self, redis: Any, rules: list[dict[str, Any]] | None = None, allowlist: list[str] | None = None):
        self.redis = redis
        self.rules = rules if rules is not None else load_rules()
        self.allowlist = [ipaddress.ip_network(value, strict=False) for value in (allowlist or [])]

    def set_rules(self, rules: list[dict[str, Any]]) -> None:
        self.rules = list(rules)

    def _allowed(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            address = ipaddress.ip_address(ip)
            return any(address in network for network in self.allowlist)
        except ValueError:
            return False

    @staticmethod
    def _matches(event: SecurityEvent, selection: dict[str, Any]) -> bool:
        modifiers_supported = {"contains", "startswith", "endswith", "re", "regex", "all", "in"}
        for field_spec, expected in selection.items():
            parts = field_spec.split("|")
            field, modifiers = parts[0], set(parts[1:])
            value = event.field_value(field)
            if isinstance(expected, dict):
                modifiers.update(key for key in expected if key in modifiers_supported)
                # Older local rules use {in: [...]} and {regex: "..."}.
                matcher_values = expected.get("in", expected.get("re", expected.get("regex", expected.get("contains", expected.get("startswith", expected.get("endswith", []))))))
            else:
                matcher_values = expected
            values = matcher_values if isinstance(matcher_values, list) else [matcher_values]
            actual_values = value if isinstance(value, (list, tuple, set)) else [value]
            if value is None:
                return False

            def one_match(actual: Any, pattern: Any) -> bool:
                text = str(actual)
                candidate = str(pattern)
                if "re" in modifiers or "regex" in modifiers:
                    return re.search(candidate, text, re.I) is not None
                if "contains" in modifiers:
                    return candidate.lower() in text.lower()
                if "startswith" in modifiers:
                    return text.lower().startswith(candidate.lower())
                if "endswith" in modifiers:
                    return text.lower().endswith(candidate.lower())
                return text.lower() == candidate.lower()

            # Sigma lists are OR by default; |all requires every listed value.
            if "all" in modifiers:
                if not all(any(one_match(actual, pattern) for actual in actual_values) for pattern in values):
                    return False
            elif not any(one_match(actual, pattern) for actual in actual_values for pattern in values):
                return False
        return True

    async def evaluate(self, event: SecurityEvent) -> list[Alert]:
        rules = self.rules
        ip = event.source.ip
        if self._allowed(ip):
            return []
        alerts: list[Alert] = []
        now = event.timestamp.timestamp()
        # A successful login is elevated when the same source or account breached a rule recently.
        success_rules = [r for r in rules if r.get("correlation_window") and self._matches(event, r["selection"])]
        if success_rules:
            keys = [f"siem:recent:{key}:{value}" for key, value in (("ip", ip), ("user", event.user.name)) if value]
            matched = []
            for key in keys:
                matched.extend(await self.redis.smembers(key))
            if matched:
                rule = success_rules[0]
                dedup = f"siem:cooldown:{rule['rule_id']}:{ip or event.user.name}"
                matched_ids = list(dict.fromkeys(x.decode() if isinstance(x, bytes) else str(x) for x in matched))[-100:]
                alert = self._alert(rule, event, matched_ids)
                if await self._emit_alert(alert, dedup, int(rule.get("cooldown") or rule["correlation_window"]), [], []):
                    alerts.append(alert)
        for rule in rules:
            # Correlation-only rules are emitted by their parent detection flow.
            if rule.get("correlation_window") or rule.get("correlation_type"):
                continue
            if rule.get("allowlist"):
                rule_networks = [ipaddress.ip_network(value, strict=False) for value in rule["allowlist"]]
                try:
                    if ip and any(ipaddress.ip_address(ip) in network for network in rule_networks):
                        continue
                except ValueError:
                    pass
            variants = [rule]
            for index, alternate in enumerate(rule.get("alternates", []), start=1):
                selection = dict(rule["selection"])
                for alt_field, alt_value in alternate.get("selection", {}).items():
                    alt_base = alt_field.split("|", 1)[0]
                    selection = {key: value for key, value in selection.items() if key.split("|", 1)[0] != alt_base}
                    selection[alt_field] = alt_value
                variants.append({**rule, **alternate, "selection": selection, "_variant": index})
            for variant in variants:
                if not self._matches(event, variant["selection"]):
                    continue
                threshold = int(variant.get("threshold", 1))
                if threshold == 1:
                    group_values = [(field, event.field_value(field)) for field in variant.get("group_by", []) if event.field_value(field) not in (None, "")]
                    group = "|".join(f"{field}={value}" for field, value in group_values) or f"event={event.event_id}"
                    cooldown_key = f"siem:cooldown:{rule['rule_id']}:{group}:event:{event.event_id}"
                    recent_ip = f"siem:recent:ip:{ip}" if ip else ""
                    recent_user = f"siem:recent:user:{event.user.name}" if event.user.name else ""
                    alert = self._alert(rule, event, [event.event_id])
                    if await self._emit_alert(alert, cooldown_key, int(variant.get("cooldown") or 60), [event.event_id], [recent_ip, recent_user]):
                        alerts.append(alert)
                    continue
                groupings = [[(field, event.field_value(field))] for field in variant["group_by"] if event.field_value(field) not in (None, "")] if variant.get("group_mode") == "any" else [[(field, event.field_value(field)) for field in variant["group_by"] if event.field_value(field) not in (None, "")]]
                for group_values in groupings:
                    if not group_values or (variant.get("group_mode") != "any" and len(group_values) != len(variant["group_by"])):
                        continue
                    group = "|".join(f"{field}={value}" for field, value in group_values)
                    variant_key = f":alt{variant['_variant']}" if variant.get("_variant") else ""
                    bucket = f"siem:window:{rule['rule_id']}{variant_key}:{group}"
                    distinct_fields = variant.get("distinct_fields") or ([variant["distinct_field"]] if variant.get("distinct_field") else [])
                    distinct_values = [event.field_value(field) for field in distinct_fields]
                    member = f"{event.event_id}|{json.dumps(distinct_values, separators=(',', ':')) if distinct_fields else ''}"
                    await self.redis.zadd(bucket, {member: now})
                    await self.redis.zremrangebyscore(bucket, "-inf", now - int(variant["timeframe"]))
                    await self.redis.expire(bucket, int(variant["timeframe"]) + 5)
                    members = await self.redis.zrangebyscore(bucket, now - int(variant["timeframe"]), "+inf")
                    values = [m.decode() if isinstance(m, bytes) else str(m) for m in members]
                    distinct_sets: list[set[str]] = [set() for _ in distinct_fields]
                    for value in values:
                        suffix = value.split("|", 1)[1] if "|" in value else ""
                        if suffix:
                            try: fields_value = json.loads(suffix)
                            except ValueError: fields_value = [suffix]
                            for index, field_value in enumerate(fields_value[:len(distinct_sets)]):
                                if field_value not in (None, ""): distinct_sets[index].add(str(field_value))
                    if len(values) < threshold:
                        continue
                    if variant.get("distinct_threshold") and distinct_sets and len(distinct_sets[0]) < int(variant["distinct_threshold"]):
                        continue
                    if variant.get("distinct_thresholds") and not any(len(distinct_values) >= threshold for distinct_values, threshold in zip(distinct_sets, variant["distinct_thresholds"])):
                        continue
                    cooldown_key = f"siem:cooldown:{rule['rule_id']}:{group}{variant_key}"
                    ids = [v.split("|", 1)[0] for v in values]
                    recent_ip = f"siem:recent:ip:{ip}" if ip else ""
                    recent_user = f"siem:recent:user:{event.user.name}" if event.user.name else ""
                    alert = self._alert(rule, event, ids[-100:])
                    if await self._emit_alert(alert, cooldown_key, int(variant.get("cooldown") or variant["timeframe"]), ids[-100:], [recent_ip, recent_user]):
                        alerts.append(alert)
                        if ip:
                            await self.redis.sadd(f"siem:chain:{ip}", str(rule["rule_id"]))
                            await self.redis.expire(f"siem:chain:{ip}", 900)
                        if str(rule["rule_id"]) in {"1001", "1002", "1003"} and ip:
                            recent = await self.redis.smembers(f"siem:chain:{ip}")
                            chain_ids = {v.decode() if isinstance(v, bytes) else str(v) for v in recent}
                            if chain_ids.intersection({"2001", "2002", "2003", "2004"}):
                                chain_rule = next((r for r in rules if r.get("correlation_type") == "recon_to_bruteforce"), None)
                                if chain_rule:
                                    chain_alert = self._alert(chain_rule, event, ids[-100:])
                                    chain_key = f"siem:cooldown:{chain_rule['rule_id']}:{ip}"
                                    if await self._emit_alert(chain_alert, chain_key, int(chain_rule.get("cooldown") or 900), ids[-100:], []): alerts.append(chain_alert)
        if alerts:
            for alert in list(alerts):
                if alert.rule_id == "9001":
                    continue
                tactic = self._tactic_tag(alert.mitre_tactic)
                entity_keys = [f"siem:killchain:ip:{alert.source_ip}" for _ in [0] if alert.source_ip]
                entity_keys += [f"siem:killchain:host:{alert.host_name}" for _ in [0] if alert.host_name]
                for entity_key in entity_keys:
                    await self.redis.zadd(entity_key, {f"{tactic}|{alert.rule_id}|{event.event_id}": now})
                    await self.redis.zremrangebyscore(entity_key, "-inf", now - 1800)
                    await self.redis.expire(entity_key, 1805)
                    chain_events = await self.redis.zrangebyscore(entity_key, now - 1800, "+inf")
                    parsed = [str(item).split("|", 2) for item in chain_events]
                    tactics = {item[0] for item in parsed if len(item) == 3}
                    if len(tactics) >= 2:
                        chain_rule = next((item for item in rules if str(item.get("rule_id")) == "9001" or item.get("correlation_type") == "cross_tactic"), None)
                        if chain_rule:
                            ids = list(dict.fromkeys(item[2] for item in parsed if len(item) == 3))[-100:]
                            cross_alert = Alert(rule_id="9001", rule_name=chain_rule.get("name", "Cross-Tactic Kill Chain"), severity=15, description=f"Activity associated with {', '.join(sorted(tactics))} occurred on one entity within 30 minutes.", mitre_tactic="Multiple Tactics", mitre_technique="Cross-Tactic Correlation", matched_events=ids, source_ip=alert.source_ip, host_name=alert.host_name, user_name=alert.user_name, response={"action": "notify"})
                            key_id = alert.source_ip or alert.host_name
                            if await self._emit_alert(cross_alert, f"siem:cooldown:9001:{key_id}", int(chain_rule.get("cooldown") or 1800), ids, []):
                                alerts.append(cross_alert)
                            break
        return alerts

    @staticmethod
    def _tactic_tag(tactic: str) -> str:
        known = {"reconnaissance": "reconnaissance", "credential access": "credential_access", "credential-access": "credential_access", "discovery": "discovery"}
        return known.get(tactic.lower(), tactic.lower().replace("-", "_").replace(" ", "_"))

    async def _emit_alert(self, alert: Alert, cooldown_key: str, cooldown: int, matched_ids: list[str], recent_keys: list[str]) -> bool:
        recent_keys = list(recent_keys[:2])
        recent_keys.extend([""] * (2 - len(recent_keys)))
        emitted = await self.redis.eval(EMIT_ALERT_SCRIPT, 4, cooldown_key, ALERT_OUTBOX, *recent_keys, alert.model_dump_json(), cooldown, 900, json.dumps(matched_ids))
        return bool(int(emitted))

    @staticmethod
    def _alert(rule: dict[str, Any], event: SecurityEvent, matched: list[str]) -> Alert:
        response = {"action": "block", "ip": event.source.ip, "duration_seconds": 3600} if rule.get("response") == "block_source" and event.source.ip else {"action": "notify"}
        return Alert(rule_id=str(rule["rule_id"]), rule_name=rule["name"], severity=int(rule["severity"]), description=rule.get("description", ""), mitre_tactic=rule.get("mitre_tactic", "Credential Access"), mitre_technique=rule.get("mitre_technique", "T1110"), matched_events=matched, source_ip=event.source.ip, host_name=event.host.name, user_name=event.user.name, response=response)
