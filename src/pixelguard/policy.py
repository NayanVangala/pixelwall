"""Deterministic, sub-millisecond YAML policy engine for PixelGuard."""

from __future__ import annotations

import fnmatch
import re
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

from pixelguard.models import (
    ActionContext,
    ActionRequest,
    ActionType,
    EvaluationResult,
    PolicyConfig,
    PolicyRule,
)


def _to_tuple(value: str | list[str] | None) -> tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _has_glob(pattern: str) -> bool:
    return any(ch in pattern for ch in ("*", "?", "["))


def _match_glob_or_exact(value: str, patterns: tuple[str, ...]) -> bool:
    if not value:
        return False
    lowered = value.lower()
    for pat in patterns:
        pat_low = pat.lower()
        if _has_glob(pat_low):
            if fnmatch.fnmatchcase(lowered, pat_low):
                return True
        elif lowered == pat_low:
            return True
    return False


def _match_domain(actual_domain: str | None, patterns: tuple[str, ...]) -> bool:
    """Match exact domain, subdomain (e.g., checkout.stripe.com matches stripe.com), or glob."""
    if not actual_domain:
        return False
    host = actual_domain.strip().lower().rstrip(".")
    for pat in patterns:
        pat_low = pat.strip().lower().rstrip(".")
        if not pat_low:
            continue
        if _has_glob(pat_low):
            if fnmatch.fnmatchcase(host, pat_low):
                return True
        elif host == pat_low or host.endswith(f".{pat_low}"):
            return True
    return False


# Agents and MCP servers spell keys differently (xdotool, pyautogui, macOS names).
# Collapse them to one canonical name so a single policy pattern catches every spelling.
# "delete" maps to backspace because on macOS the key labelled Delete is backspace.
_KEY_ALIASES = {
    "command": "cmd", "meta": "cmd", "super": "cmd", "win": "cmd", "windows": "cmd",
    "⌘": "cmd", "cmd_l": "cmd", "cmd_r": "cmd", "super_l": "cmd", "super_r": "cmd",
    "control": "ctrl", "ctl": "ctrl", "control_l": "ctrl", "control_r": "ctrl", "⌃": "ctrl",
    "option": "alt", "opt": "alt", "alt_l": "alt", "alt_r": "alt", "⌥": "alt",
    "shift_l": "shift", "shift_r": "shift", "⇧": "shift",
    "return": "enter", "kp_enter": "enter", "↩": "enter",
    "delete": "backspace", "back_space": "backspace", "⌫": "backspace",
    "esc": "escape",
}
_MODIFIER_ORDER = ("cmd", "ctrl", "alt", "shift")


def _normalize_hotkey(combo: str) -> str:
    """Canonicalize a key combo: alias names, modifiers first in fixed order, no duplicates.

    ``"Return+Command"``, ``"cmd+enter"`` and ``"super+Return"`` all become ``"cmd+enter"``.
    """
    seen: list[str] = []
    for raw in combo.split("+"):
        key = raw.strip().lower()
        if not key:
            continue
        key = _KEY_ALIASES.get(key, key)
        if key not in seen:
            seen.append(key)
    mods = [m for m in _MODIFIER_ORDER if m in seen]
    others = [k for k in seen if k not in _MODIFIER_ORDER]
    return "+".join(mods + others)


@dataclass(frozen=True)
class _CompiledRule:
    rule: PolicyRule
    actions: frozenset[ActionType] | None
    app_patterns: tuple[str, ...] | None
    domain_patterns: tuple[str, ...] | None
    role_patterns: tuple[str, ...] | None
    hotkey_patterns: tuple[str, ...] | None
    element_label_re: re.Pattern[str] | None
    window_title_re: re.Pattern[str] | None
    text_re: re.Pattern[str] | None

    def matches(self, action: ActionRequest, context: ActionContext) -> bool:
        if not self.rule.enabled:
            return False

        if self.actions is not None and action.action not in self.actions:
            return False

        if self.app_patterns is not None and not _match_glob_or_exact(
            context.app_name, self.app_patterns
        ):
            return False

        if self.domain_patterns is not None and not _match_domain(
            context.url_domain, self.domain_patterns
        ):
            return False

        if self.role_patterns is not None and not _match_glob_or_exact(
            context.element_role, self.role_patterns
        ):
            return False

        if self.element_label_re is not None and (
            not context.element_label or not self.element_label_re.search(context.element_label)
        ):
            return False

        if self.window_title_re is not None and (
            not context.window_title or not self.window_title_re.search(context.window_title)
        ):
            return False

        if self.text_re is not None:
            payload = action.effective_text
            if not payload or not self.text_re.search(payload):
                return False

        if self.hotkey_patterns is not None:
            actual_hotkey = _normalize_hotkey("+".join(action.keys))
            if not _match_glob_or_exact(actual_hotkey, self.hotkey_patterns):
                return False

        return True


def _compile_regex(pattern: str | None, rule_name: str, field_name: str) -> re.Pattern[str] | None:
    if pattern is None:
        return None
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(
            f"Invalid regex in rule '{rule_name}' field '{field_name}': {exc}"
        ) from exc


class PolicyEngine:
    """Evaluates intercepted actions against pre-compiled deterministic rules."""

    def __init__(self, config: PolicyConfig) -> None:
        self._config = config
        self._compiled_rules: tuple[_CompiledRule, ...] = tuple(
            self._compile_rule(rule) for rule in config.rules
        )

    @property
    def config(self) -> PolicyConfig:
        return self._config

    @property
    def rule_count(self) -> int:
        return len(self._compiled_rules)

    @classmethod
    def from_yaml(cls, path: str | Path) -> PolicyEngine:
        policy_path = Path(path).expanduser()
        if not policy_path.is_file():
            raise FileNotFoundError(f"Policy file not found: {policy_path}")
        raw_text = policy_path.read_text(encoding="utf-8")
        return cls.from_yaml_str(raw_text)

    @classmethod
    def from_yaml_str(cls, raw_yaml: str) -> PolicyEngine:
        data = yaml.safe_load(raw_yaml)
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise TypeError("Policy YAML root must be a mapping.")
        config = PolicyConfig.model_validate(data)
        return cls(config)

    @staticmethod
    def _compile_rule(rule: PolicyRule) -> _CompiledRule:
        match = rule.match
        hotkey_raw = _to_tuple(match.hotkey)
        hotkey_patterns = (
            tuple(_normalize_hotkey(item) for item in hotkey_raw)
            if hotkey_raw is not None
            else None
        )
        return _CompiledRule(
            rule=rule,
            actions=frozenset(rule.actions) if rule.actions is not None else None,
            app_patterns=_to_tuple(match.app),
            domain_patterns=_to_tuple(match.domain),
            role_patterns=_to_tuple(match.element_role),
            hotkey_patterns=hotkey_patterns,
            element_label_re=_compile_regex(
                match.element_label_regex, rule.name, "element_label_regex"
            ),
            window_title_re=_compile_regex(
                match.window_title_regex, rule.name, "window_title_regex"
            ),
            text_re=_compile_regex(match.text_regex, rule.name, "text_regex"),
        )

    def evaluate(
        self,
        action: ActionRequest,
        context: ActionContext,
    ) -> EvaluationResult:
        """Evaluate rules top-to-bottom; first matching rule wins."""
        start = time.perf_counter()
        for compiled in self._compiled_rules:
            if compiled.matches(action, context):
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                reason = compiled.rule.description or f"Matched rule '{compiled.rule.name}'"
                return EvaluationResult(
                    verdict=compiled.rule.verdict,
                    matched_rule=compiled.rule.name,
                    reason=reason,
                    is_default=False,
                    latency_ms=round(elapsed_ms, 4),
                )

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return EvaluationResult(
            verdict=self._config.default_action,
            matched_rule=None,
            reason=f"No rule matched; applied default_action={self._config.default_action.value}",
            is_default=True,
            latency_ms=round(elapsed_ms, 4),
        )
