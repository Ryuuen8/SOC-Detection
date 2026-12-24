from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import uuid
from pathlib import Path
from typing import Any, Callable, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator
from watchfiles import Change, awatch

logger = logging.getLogger("siem.rules")
_ROOT_RULES_DIR = Path(__file__).resolve().parents[3] / "rules"
_APP_RULES_DIR = Path(__file__).resolve().parents[2] / "rules"
DEFAULT_RULES_DIR = _ROOT_RULES_DIR if _ROOT_RULES_DIR.is_dir() else _APP_RULES_DIR


def _validate_regex_selector(selector: Any) -> None:
    if isinstance(selector, list):
        for item in selector:
            _validate_regex_selector(item)
        return
    if not isinstance(selector, dict):
        return
    for field_spec, expected in selector.items():
        uses_regex = "re" in str(field_spec).split("|")[1:] or "regex" in str(field_spec).split("|")[1:]
        patterns = []
        if uses_regex:
            patterns.extend(expected if isinstance(expected, list) else [expected])
        elif isinstance(expected, dict):
            for key in ("re", "regex"):
                if key in expected:
                    value = expected[key]
                    patterns.extend(value if isinstance(value, list) else [value])
        for pattern in patterns:
            try:
                re.compile(str(pattern))
            except re.error as exc:
                raise ValueError(f"Invalid regex for selector {field_spec!r}: {exc}") from exc


def compile_rule_metadata(rule: dict[str, Any]) -> dict[str, Any]:
    field_specs: dict[str, tuple[str, frozenset[str]]] = {}
    regexes: dict[str, re.Pattern[str]] = {}

    def collect(selector: Any) -> None:
        if isinstance(selector, list):
            for item in selector:
                collect(item)
            return
        if not isinstance(selector, dict):
            return
        for field_spec, expected in selector.items():
            if not isinstance(field_spec, str):
                continue
            parts = field_spec.split("|")
            modifiers = frozenset(parts[1:])
            field_specs[field_spec] = (parts[0], modifiers)
            patterns: list[Any] = []
            if modifiers.intersection({"re", "regex"}):
                patterns.extend(expected if isinstance(expected, list) else [expected])
            if isinstance(expected, dict):
                for modifier in ("re", "regex"):
                    if modifier in expected:
                        value = expected[modifier]
                        patterns.extend(value if isinstance(value, list) else [value])
            for pattern in patterns:
                regexes[str(pattern)] = re.compile(str(pattern))

    collect(rule.get("selection", {}))
    for selector_name, selector in (rule.get("detection") or {}).items():
        if selector_name != "condition":
            collect(selector)
    for alternate in rule.get("alternates", []):
        if isinstance(alternate, dict):
            collect(alternate.get("selection", {}))

    return {
        "_compiled_field_specs": field_specs,
        "_compiled_regexes": regexes,
        "_normalized_tactic": str(rule.get("mitre_tactic", "")).lower().replace("-", "_").replace(" ", "_"),
    }


class RuleDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    rule_id: str = Field(min_length=1, max_length=64)
    rule_number: int | None = Field(default=None, ge=1)
    id: str | None = None
    title: str | None = None
    status: Literal["stable", "test", "experimental", "deprecated", "unsupported", "in-development"] | None = None
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    severity: int = Field(ge=1, le=15)
    references: list[str] = Field(default_factory=list)
    logsource: dict[str, Any] = Field(default_factory=dict)
    detection: dict[str, Any] = Field(default_factory=dict)
    falsepositives: list[str] = Field(default_factory=list)
    level: Literal["informational", "low", "medium", "high", "critical"] | None = None
    tags: list[str] = Field(default_factory=list)
    mitre_tactic: str = "Credential Access"
    mitre_tactic_id: str | None = None
    mitre_technique: str = "T1110"
    selection: dict[str, Any] = Field(default_factory=dict)
    condition: str | list[str] | None = None
    timeframe: int = Field(default=60, gt=0)
    group_by: list[str] = Field(default_factory=list)
    threshold: int = Field(default=1, gt=0)
    distinct_field: str | None = None
    distinct_fields: list[str] = Field(default_factory=list)
    distinct_thresholds: list[int] = Field(default_factory=list)
    distinct_threshold: int | None = Field(default=None, gt=0)
    cooldown: int | None = Field(default=None, gt=0)
    response: Literal["block_source", "notify"] = "notify"
    tool_identifier: str | None = None
    correlation_window: int | None = Field(default=None, gt=0)
    group_mode: Literal["all", "any"] = "all"
    correlation_type: str | None = None
    alternates: list[dict[str, Any]] = Field(default_factory=list)
    allowlist: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def normalize_sigma_fields(cls, values: Any) -> Any:
        if not isinstance(values, dict):
            return values
        values = dict(values)
        if "rule_id" not in values and values.get("rule_number") is not None:
            values["rule_id"] = str(values["rule_number"])
        if values.get("rule_number") is None and str(values.get("rule_id", "")).isdigit():
            values["rule_number"] = int(values["rule_id"])
        if "rule_id" not in values and values.get("id"):
            values["rule_id"] = values["id"]
        if "name" not in values and values.get("title"):
            values["name"] = values["title"]
        if "selection" not in values and isinstance(values.get("detection"), dict):
            detection = values["detection"]
            selector_names = [key for key, value in detection.items() if key != "condition" and isinstance(value, (dict, list))]
            condition = detection.get("condition", "selection")
            values["condition"] = condition if isinstance(condition, str) else None
            if selector_names == [condition] or (isinstance(condition, str) and condition.strip() in selector_names):
                values["selection"] = detection.get(condition.strip(), {}) if isinstance(condition, str) else detection.get(condition, {})
        if "severity" not in values and values.get("level"):
            values["severity"] = {"informational": 2, "low": 4, "medium": 7, "high": 11, "critical": 15}[values["level"]]
        sigma_fields = {"id", "title", "status", "references", "logsource", "detection", "falsepositives", "level", "tags"}
        if sigma_fields.intersection(values):
            missing = sigma_fields.difference(values)
            if missing:
                raise ValueError(f"Sigma metadata fields are required: {', '.join(sorted(missing))}")
        return values

    @model_validator(mode="after")
    def validate_sigma_identity(self) -> "RuleDefinition":
        if self.id is not None:
            try:
                parsed = uuid.UUID(self.id)
            except ValueError as exc:
                raise ValueError("id must be a UUIDv4") from exc
            if parsed.version != 4:
                raise ValueError("id must be a UUIDv4")
        if self.detection:
            condition = self.detection.get("condition")
            selectors = {key for key, value in self.detection.items() if key != "condition" and isinstance(value, (dict, list))}
            if not isinstance(condition, (str, list)) or not selectors:
                raise ValueError("detection.condition must reference at least one selector")
            expressions = condition if isinstance(condition, list) else [condition]
            for expression in expressions:
                if not isinstance(expression, str):
                    raise ValueError("detection.condition list entries must be strings")
                words = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|\bof\b|[A-Za-z_][A-Za-z0-9_*]*|\d+", expression, re.I)
                references = [word for word in words if word.lower() not in {"and", "or", "not", "of", "all", "them", "1"} and word not in {"(", ")"}]
                if not references or any(ref not in selectors and not (ref.endswith("*") and any(name.startswith(ref[:-1]) for name in selectors)) for ref in references):
                    raise ValueError("detection.condition references an unknown selector")
        if self.tags and not any(re.fullmatch(r"attack\.[a-z0-9_-]+(?:\.[0-9]{3})?", tag) for tag in self.tags):
            raise ValueError("Sigma ATT&CK tags must use the attack.<lowercase_namespace> format")
        if self.id is not None:
            if not any(tag.startswith("attack.") and not re.fullmatch(r"attack\.t[0-9]{4}(?:\.[0-9]{3})?", tag) for tag in self.tags):
                raise ValueError("Sigma rules require a lowercase ATT&CK tactic tag")
            if not any(re.fullmatch(r"attack\.t[0-9]{4}(?:\.[0-9]{3})?", tag) for tag in self.tags):
                raise ValueError("Sigma rules require an ATT&CK technique tag")
            if not self.logsource or not self.falsepositives or not self.references:
                raise ValueError("Sigma rules require logsource, references, and falsepositives")
        _validate_regex_selector(self.selection)
        for key, selector in self.detection.items():
            if key != "condition":
                _validate_regex_selector(selector)
        for alternate in self.alternates:
            _validate_regex_selector(alternate.get("selection") if isinstance(alternate, dict) else None)
        return self


class RuleRegistry:
    """Validate rule files before atomically publishing a new immutable snapshot."""

    def __init__(self, directory: str | Path | None = None):
        self.directory = Path(directory or os.getenv("RULES_DIR", DEFAULT_RULES_DIR))
        self._lock = asyncio.Lock()
        self._rules: tuple[RuleDefinition, ...] = ()
        self._engine_rules: tuple[dict[str, Any], ...] = ()
        self.last_error: str | None = None

    @property
    def snapshot(self) -> tuple[RuleDefinition, ...]:
        return self._rules

    @property
    def engine_rules(self) -> list[dict[str, Any]]:
        return [dict(rule) for rule in self._engine_rules]

    def public_rules(self) -> list[dict[str, Any]]:
        return [rule.model_dump() for rule in self._rules]

    @staticmethod
    def _compile_rules(rules: tuple[RuleDefinition, ...]) -> tuple[dict[str, Any], ...]:
        engine_rules = []
        for rule in rules:
            item = rule.model_dump()
            item.update(compile_rule_metadata(item))
            engine_rules.append(item)
        return tuple(engine_rules)

    def _publish_rules(self, rules: tuple[RuleDefinition, ...]) -> None:
        engine_rules = self._compile_rules(rules)
        self._rules = rules
        self._engine_rules = engine_rules

    def _read_files(self) -> tuple[RuleDefinition, ...]:
        paths = sorted((*self.directory.glob("*.yml"), *self.directory.glob("*.yaml")))
        if not paths:
            raise ValueError(f"No .yml or .yaml rule files found in {self.directory}")
        loaded: list[RuleDefinition] = []
        ids: set[str] = set()
        sigma_ids: set[str] = set()
        for path in paths:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
                raise ValueError(f"{path.name}: expected a top-level rules list")
            for index, raw_rule in enumerate(document["rules"]):
                try:
                    rule = RuleDefinition.model_validate(raw_rule)
                except Exception as exc:
                    raise ValueError(f"{path.name}: rule at index {index} is invalid: {exc}") from exc
                if rule.rule_id in ids:
                    raise ValueError(f"Duplicate rule_id {rule.rule_id!r} across rule files")
                ids.add(rule.rule_id)
                if rule.id and rule.id in sigma_ids:
                    raise ValueError(f"Duplicate Sigma UUID {rule.id!r} across rule files")
                if rule.id:
                    sigma_ids.add(rule.id)
                loaded.append(rule)
        if not loaded:
            raise ValueError("No detection rules were defined")
        return tuple(loaded)

    def _signature(self) -> tuple[tuple[str, str], ...]:
        paths = sorted((*self.directory.glob("*.yml"), *self.directory.glob("*.yaml")))
        result = []
        for path in paths:
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                digest = "unreadable"
            result.append((str(path), digest))
        return tuple(result)

    async def load_initial(self) -> None:
        candidate = self._read_files()
        self._publish_rules(candidate)
        logger.info("Loaded %d detection rules from %s", len(candidate), self.directory)

    async def reload(self) -> dict[str, Any]:
        async with self._lock:
            previous = self._rules
            try:
                candidate = self._read_files()
                engine_rules = self._compile_rules(candidate)
            except Exception as exc:
                self.last_error = str(exc)
                logger.error("Rejected detection rule reload; retaining previous rules: %s", exc)
                return {"loaded": [], "updated": [], "removed": [], "rejected": [{"error": str(exc)}]}
            old_by_id = {rule.rule_id: rule for rule in previous}
            new_by_id = {rule.rule_id: rule for rule in candidate}
            loaded = sorted(new_by_id.keys() - old_by_id.keys())
            removed = sorted(old_by_id.keys() - new_by_id.keys())
            updated = sorted(key for key in old_by_id.keys() & new_by_id.keys() if old_by_id[key] != new_by_id[key])
            self._rules = candidate
            self._engine_rules = engine_rules
            self.last_error = None
            logger.info("Reloaded rules: loaded=%s updated=%s removed=%s", loaded, updated, removed)
            return {"loaded": loaded, "updated": updated, "removed": removed, "rejected": []}

    async def watch(self, on_update: Callable[[list[dict[str, Any]]], None] | None = None) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        previous_signature = self._signature()
        async for changes in awatch(self.directory, force_polling=True, poll_delay_ms=500, debounce=300, rust_timeout=1000, yield_on_timeout=True):
            relevant = [path for change, path in changes if change in (Change.added, Change.modified, Change.deleted) and Path(path).suffix.lower() in {".yml", ".yaml"}]
            current_signature = self._signature()
            if relevant or current_signature != previous_signature:
                await asyncio.sleep(0.1)
                result = await self.reload()
                if not result["rejected"] and on_update:
                    on_update(self.engine_rules)
                previous_signature = self._signature()

