from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, unquote_plus

from app.engine.registry import DEFAULT_RULES_DIR, RuleRegistry, compile_rule_metadata
from app.engine.tool_identifier import identify_tool
from app.schemas.events import Alert, SecurityEvent
from app.ueba.baseline import analyze_event, record_alert_risk, rollback_alert_risk

RULES_PATH = DEFAULT_RULES_DIR
ALERT_OUTBOX = "stream:alerts_outbox"
# Only these brute-force detections prime the recent-IP/user sets consumed by rule 1004.
RECENT_PRIMING_RULE_IDS = {"1001", "1002", "1003"}
TRACKED_KILL_CHAIN_TACTICS = (
    "reconnaissance",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
)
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
    registry._publish_rules(registry._read_files())
    return registry.engine_rules


class Correlator:
    def __init__(self, redis: Any, rules: list[dict[str, Any]] | None = None, allowlist: list[str] | None = None):
        self.redis = redis
        self.allowlist = [ipaddress.ip_network(value, strict=False) for value in (allowlist or [])]
        self.set_rules(rules if rules is not None else load_rules())

    def set_rules(self, rules: list[dict[str, Any]]) -> None:
        self.rules = list(rules)
        for rule in self.rules:
            if "_compiled_regexes" not in rule or "_compiled_field_specs" not in rule:
                rule.update(compile_rule_metadata(rule))
            rule["_compiled_allowlist"] = tuple(
                ipaddress.ip_network(value, strict=False) for value in rule.get("allowlist", [])
            )
        self._detection_rules = [
            rule for rule in self.rules
            if not rule.get("correlation_window") and not rule.get("correlation_type")
        ]
        self._success_rules = [rule for rule in self.rules if rule.get("correlation_window")]
        self._rules_by_id = {str(rule.get("rule_id")): rule for rule in self.rules}
        self._rules_by_correlation_type = {
            rule.get("correlation_type"): rule for rule in self.rules if rule.get("correlation_type")
        }
        self._tactics_by_rule = {
            str(rule.get("rule_id")): rule.get("_normalized_tactic") or self._tactic_tag(rule.get("mitre_tactic", ""))
            for rule in self.rules
        }

    def _allowed(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            address = ipaddress.ip_address(ip)
            return any(address in network for network in self.allowlist)
        except ValueError:
            return False

    @staticmethod
    def _recent_keys(event: SecurityEvent, rule: dict[str, Any]) -> list[str]:
        if str(rule.get("rule_id")) not in RECENT_PRIMING_RULE_IDS:
            return []
        return [f"siem:recent:ip:{event.source.ip}" if event.source.ip else "", f"siem:recent:user:{event.user.name}" if event.user.name else ""]

    @staticmethod
    def _matches(
        event: SecurityEvent,
        selection: dict[str, Any],
        compiled_regexes: dict[str, re.Pattern[str]] | None = None,
        field_specs: dict[str, tuple[str, frozenset[str]]] | None = None,
    ) -> bool:
        if isinstance(selection, list):
            return any(
                Correlator._matches(event, item, compiled_regexes, field_specs)
                for item in selection if isinstance(item, dict)
            )
        modifiers_supported = {"contains", "startswith", "endswith", "re", "regex", "all", "in", "exists"}
        for field_spec, expected in selection.items():
            prepared = (field_specs or {}).get(field_spec)
            if prepared:
                field, prepared_modifiers = prepared
                modifiers = set(prepared_modifiers)
            else:
                parts = field_spec.split("|")
                field, modifiers = parts[0], set(parts[1:])
            value = event.field_value(field)
            if isinstance(expected, dict):
                modifiers.update(key for key in expected if key in modifiers_supported)
                # Older local rules use {in: [...]} and {regex: "..."}.
                matcher_values = expected.get("in", expected.get("re", expected.get("regex", expected.get("contains", expected.get("startswith", expected.get("endswith", []))))))
                if "exists" in modifiers:
                    wanted = bool(expected.get("exists"))
                    if (value is not None) != wanted:
                        return False
                    continue
            else:
                matcher_values = expected
            values = matcher_values if isinstance(matcher_values, list) else [matcher_values]
            actual_values = value if isinstance(value, (list, tuple, set)) else [value]
            if "exists" in modifiers:
                wanted = expected if isinstance(expected, bool) else True
                if (value is not None) != wanted:
                    return False
                continue
            if value is None:
                return False

            def one_match(actual: Any, pattern: Any) -> bool:
                candidate = str(pattern)
                texts = [str(actual)]
                # Keep the event's original URI intact, but also compare against
                # percent-decoded forms. Apply twice for common double-encoded
                # traversal strings while retaining plus signs and form-style
                # spaces as separate candidates.
                if field in {"http.path", "http.request_body"}:
                    for _ in range(2):
                        prior = list(texts)
                        texts.extend(decoded for text in prior for decoded in (unquote(text), unquote_plus(text)) if decoded not in texts)
                for text in texts:
                    if "re" in modifiers or "regex" in modifiers:
                        compiled = (compiled_regexes or {}).get(candidate)
                        if compiled is None:
                            compiled = re.compile(candidate)
                        if compiled.search(text) is not None:
                            return True
                    elif "contains" in modifiers:
                        if candidate.lower() in text.lower():
                            return True
                    elif "startswith" in modifiers:
                        if text.lower().startswith(candidate.lower()):
                            return True
                    elif "endswith" in modifiers:
                        if text.lower().endswith(candidate.lower()):
                            return True
                    elif text.lower() == candidate.lower():
                        return True
                return False

            # Sigma lists are OR by default; |all requires every listed value.
            if "all" in modifiers:
                if not all(any(one_match(actual, pattern) for actual in actual_values) for pattern in values):
                    return False
            elif not any(one_match(actual, pattern) for actual in actual_values for pattern in values):
                return False
        return True

    @classmethod
    def _rule_matches(cls, event: SecurityEvent, rule: dict[str, Any]) -> bool:
        compiled_regexes = rule.get("_compiled_regexes")
        field_specs = rule.get("_compiled_field_specs")
        if rule.get("_variant"):
            return cls._matches(event, rule.get("selection", {}), compiled_regexes, field_specs)
        detection = rule.get("detection") or {}
        condition = detection.get("condition", rule.get("condition"))
        selectors = {key: value for key, value in detection.items() if key != "condition"}
        if not selectors:
            return cls._matches(event, rule.get("selection", {}), compiled_regexes, field_specs)
        matched = {
            name: cls._matches(event, selector, compiled_regexes, field_specs)
            for name, selector in selectors.items()
        }
        if isinstance(condition, list):
            return any(
                cls._eval_condition(event, selectors, str(item), matched, compiled_regexes, field_specs)
                for item in condition
            )
        if not condition:
            return matched.get("selection", False)
        return cls._eval_condition(event, selectors, str(condition), matched, compiled_regexes, field_specs)

    @classmethod
    def _eval_condition(
        cls,
        event: SecurityEvent,
        selectors: dict[str, Any],
        expression: str,
        matched: dict[str, bool] | None = None,
        compiled_regexes: dict[str, re.Pattern[str]] | None = None,
        field_specs: dict[str, tuple[str, frozenset[str]]] | None = None,
    ) -> bool:
        tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][A-Za-z0-9_*]*", expression, re.I)
        if not tokens:
            return False
        position = 0

        def selector_matches(name: str) -> bool:
            if matched is not None and name in matched:
                return matched[name]
            return cls._matches(event, selectors[name], compiled_regexes, field_specs)

        def atom() -> bool:
            nonlocal position
            if position >= len(tokens):
                raise ValueError("Unexpected end of detection condition")
            token = tokens[position]
            position += 1
            if token.lower() == "not":
                return not atom()
            if token == "(":
                value = parse_or()
                if position >= len(tokens) or tokens[position] != ")":
                    raise ValueError("Unclosed detection condition")
                position += 1
                return value
            names = [name for name in selectors if token.endswith("*") and name.startswith(token[:-1])]
            if token.lower() in {"all", "1"} and position < len(tokens) and tokens[position].lower() == "of":
                position += 1
                pattern = tokens[position] if position < len(tokens) else "*"
                position += bool(position < len(tokens))
                names = list(selectors) if pattern == "them" else [name for name in selectors if pattern.endswith("*") and name.startswith(pattern[:-1])]
                values = [selector_matches(name) for name in names]
                return bool(values) and (all(values) if token.lower() == "all" else any(values))
            if token not in selectors:
                raise ValueError(f"Unknown selector {token!r} in detection condition")
            return selector_matches(token)

        def parse_and() -> bool:
            nonlocal position
            value = atom()
            while position < len(tokens) and tokens[position].lower() == "and":
                position += 1
                right = atom()
                value = value and right
            return value

        def parse_or() -> bool:
            nonlocal position
            value = parse_and()
            while position < len(tokens) and tokens[position].lower() == "or":
                position += 1
                right = parse_and()
                value = value or right
            return value

        try:
            result = parse_or()
            return position == len(tokens) and result
        except ValueError:
            return False

    async def evaluate(self, event: SecurityEvent) -> list[Alert]:
        rules = self.rules
        ip = event.source.ip
        if self._allowed(ip):
            return []
        await analyze_event(self.redis, event)
        alerts: list[Alert] = []
        now = event.timestamp.timestamp()
        # Keep failed authentication attempts per source for Rule 4005's success-after-failures branch.
        if event.event_category == "authentication" and event.source.ip:
            auth_key = f"siem:initial_access:auth_failures:{event.source.ip}"
            if event.event_outcome == "failure":
                await self.redis.zadd(auth_key, {event.event_id: now})
                await self.redis.zremrangebyscore(auth_key, "-inf", now - 300)
                await self.redis.expire(auth_key, 305)
            elif event.event_outcome == "success":
                await self.redis.zremrangebyscore(auth_key, "-inf", now - 300)
                failures = await self.redis.zrangebyscore(auth_key, now - 300, "+inf")
                rule_4005 = next((r for r in rules if str(r.get("rule_id")) == "4005"), None)
                if len(failures) >= 3 and rule_4005 and event.user.name != "root":
                    ids = [v.decode() if isinstance(v, bytes) else str(v) for v in failures][-100:] + [event.event_id]
                    alert = self._alert(rule_4005, event, ids)
                    if await self._emit_alert(alert, f"siem:cooldown:4005:failures:{event.source.ip}", 300, ids, []):
                        alerts.append(alert)
        # A successful login is elevated when the same source or account breached a rule recently.
        success_rules = [r for r in self._success_rules if self._rule_matches(event, r)]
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
        for rule in self._detection_rules:
            if rule.get("allowlist"):
                try:
                    if ip and any(ipaddress.ip_address(ip) in network for network in rule["_compiled_allowlist"]):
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
                if not self._rule_matches(event, variant):
                    continue
                threshold = int(variant.get("threshold", 1))
                if threshold == 1:
                    group_values = [(field, event.field_value(field)) for field in variant.get("group_by", []) if event.field_value(field) not in (None, "")]
                    group = "|".join(f"{field}={value}" for field, value in group_values) or f"event={event.event_id}"
                    cooldown_key = f"siem:cooldown:{rule['rule_id']}:{group}:event:{event.event_id}"
                    recent_keys = self._recent_keys(event, rule)
                    alert = self._alert(rule, event, [event.event_id])
                    if await self._emit_alert(alert, cooldown_key, int(variant.get("cooldown") or 60), [event.event_id], recent_keys):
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
                    recent_keys = self._recent_keys(event, rule)
                    alert = self._alert(rule, event, ids[-100:])
                    if await self._emit_alert(alert, cooldown_key, int(variant.get("cooldown") or variant["timeframe"]), ids[-100:], recent_keys):
                        alerts.append(alert)
                        if ip:
                            await self.redis.sadd(f"siem:chain:{ip}", str(rule["rule_id"]))
                            await self.redis.expire(f"siem:chain:{ip}", 900)
                        if str(rule["rule_id"]) in RECENT_PRIMING_RULE_IDS and ip:
                            recent = await self.redis.smembers(f"siem:chain:{ip}")
                            chain_ids = {v.decode() if isinstance(v, bytes) else str(v) for v in recent}
                            if chain_ids.intersection({"2001", "2002", "2003", "2004"}):
                                chain_rule = self._rules_by_correlation_type.get("recon_to_bruteforce")
                                if chain_rule:
                                    chain_alert = self._alert(chain_rule, event, ids[-100:])
                                    chain_key = f"siem:cooldown:{chain_rule['rule_id']}:{ip}"
                                    if await self._emit_alert(chain_alert, chain_key, int(chain_rule.get("cooldown") or 900), ids[-100:], []): alerts.append(chain_alert)
        if alerts:
            for alert in list(alerts):
                if alert.rule_id == "9001":
                    continue
                # Operational health notifications do not represent ATT&CK activity.
                if event.event_category == "agent":
                    continue
                tactic = self._tactics_by_rule.get(str(alert.rule_id), self._tactic_tag(alert.mitre_tactic))
                entity_keys = [f"siem:killchain:ip:{alert.source_ip}" for _ in [0] if alert.source_ip]
                entity_keys += [f"siem:killchain:host:{alert.host_name}" for _ in [0] if alert.host_name]
                for entity_key in entity_keys:
                    await self.redis.zadd(entity_key, {f"{tactic}|{alert.rule_id}|{event.event_id}": now})
                    await self.redis.zremrangebyscore(entity_key, "-inf", now - 1800)
                    await self.redis.expire(entity_key, 1800)
                    chain_events = await self.redis.zrangebyscore(entity_key, now - 1800, "+inf")
                    parsed = [str(item).split("|", 2) for item in chain_events]
                    tactics = {item[0] for item in parsed if len(item) == 3}
                    if len(tactics) >= 2:
                        chain_rule = self._rules_by_id.get("9001") or self._rules_by_correlation_type.get("cross_tactic")
                        if chain_rule:
                            ids = list(dict.fromkeys(item[2] for item in parsed if len(item) == 3))[-100:]
                            rule_ids = list(dict.fromkeys(item[1] for item in parsed if len(item) == 3))
                            techniques = list(dict.fromkeys(
                                str(self._rules_by_id[rule_id].get("mitre_technique"))
                                for rule_id in rule_ids if rule_id in self._rules_by_id
                            ))
                            ordered_tactics = [tactic for tactic in TRACKED_KILL_CHAIN_TACTICS if tactic in tactics]
                            ordered_tactics.extend(sorted(tactics.difference(ordered_tactics)))
                            cross_alert = Alert(rule_id="9001", rule_number=9001, detected_tool=identify_tool(event), rule_uuid=chain_rule.get("id"), rule_name=chain_rule.get("name", "Cross-Tactic Kill Chain"), severity=15, description=f"Activity associated with {', '.join(ordered_tactics)} occurred on one entity within 30 minutes.", mitre_tactic="Multiple Tactics", mitre_technique="Cross-Tactic Correlation", matched_events=ids, correlated_rule_ids=rule_ids, mitre_techniques=techniques, source_ip=alert.source_ip, host_name=alert.host_name, user_name=alert.user_name, response={"action": "notify"}, enrichment=alert.enrichment, ioc_matched=alert.ioc_matched)
                            key_id = alert.source_ip or alert.host_name
                            if await self._emit_alert(cross_alert, f"siem:cooldown:9001:{key_id}", int(chain_rule.get("cooldown") or 1800), ids, []):
                                alerts.append(cross_alert)
                            break
        return alerts

    @staticmethod
    def _tactic_tag(tactic: str) -> str:
        return tactic.lower().replace("-", "_").replace(" ", "_")

    async def _emit_alert(self, alert: Alert, cooldown_key: str, cooldown: int, matched_ids: list[str], recent_keys: list[str]) -> bool:
        recent_keys = list(recent_keys[:2])
        recent_keys.extend([""] * (2 - len(recent_keys)))
        if alert.mitre_tactic != "Agent Health":
            scores = await record_alert_risk(self.redis, alert)
            if scores:
                ueba = dict(alert.ueba or {})
                ueba["risk_by_entity"] = scores
                entity_type = ueba.get("risk_entity_type")
                if entity_type not in scores:
                    entity_type = "user" if "user" in scores else "host"
                    ueba["risk_entity_type"] = entity_type
                    ueba["risk_entity_id"] = alert.user_name if entity_type == "user" else alert.host_name
                ueba["risk_score"] = scores[entity_type]
                alert.ueba = ueba
        try:
            emitted = await self.redis.eval(EMIT_ALERT_SCRIPT, 4, cooldown_key, ALERT_OUTBOX, *recent_keys, alert.model_dump_json(), cooldown, 900, json.dumps(matched_ids))
        except Exception:
            if alert.mitre_tactic != "Agent Health":
                await rollback_alert_risk(self.redis, alert)
            raise
        if not int(emitted) and alert.mitre_tactic != "Agent Health":
            await rollback_alert_risk(self.redis, alert)
        return bool(int(emitted))

    @staticmethod
    def _alert(rule: dict[str, Any], event: SecurityEvent, matched: list[str]) -> Alert:
        response = {"action": "block", "ip": event.source.ip, "duration_seconds": 3600} if rule.get("response") == "block_source" and event.source.ip else {"action": "notify"}
        severity = 15 if str(rule.get("rule_id")) == "4001" and event.http.status_code == 200 else int(rule["severity"])
        rule_id = str(rule["rule_id"])
        enrichment = dict(event.enrichment or {})
        ioc_matched = any((enrichment.get(key) or {}).get("is_ioc") for key in ("source_ip", "destination_ip"))
        if ioc_matched:
            # Preserve the established low/medium/high/critical score bands.
            severity = 4 if severity < 4 else 7 if severity < 7 else 11 if severity < 11 else 15 if severity < 15 else severity
        if rule_id == "9201":
            details = enrichment.get("source_ip") if (enrichment.get("source_ip") or {}).get("is_ioc") else enrichment.get("destination_ip", {})
            detected_tool = details.get("malware_family") or "threat-intel-ioc"
        else:
            detected_tool = rule.get("tool_identifier") or identify_tool(event)
        return Alert(rule_id=rule_id, rule_number=int(rule_id) if rule_id.isdigit() else None, detected_tool=detected_tool, rule_uuid=rule.get("id"), references=list(rule.get("references", [])), rule_name=rule["name"], severity=severity, description=rule.get("description", ""), mitre_tactic=rule.get("mitre_tactic", "Credential Access"), mitre_technique=rule.get("mitre_technique", "T1110"), matched_events=matched, source_ip=event.source.ip, host_name=event.host.name, user_name=event.user.name, response=response, enrichment=enrichment, ueba=dict(event.ueba or {}), ioc_matched=ioc_matched)
