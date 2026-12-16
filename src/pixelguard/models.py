"""Core Pydantic data models for PixelGuard."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ActionType(str, Enum):
    """Standard computer-use actions intercepted by PixelGuard."""

    CLICK = "click"
    DOUBLE_CLICK = "double_click"
    TYPE_TEXT = "type_text"
    PRESS_HOTKEY = "press_hotkey"
    RUN_COMMAND = "run_command"
    CUSTOM = "custom"


class Verdict(str, Enum):
    """Deterministic policy verdict."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ActionRequest(BaseModel):
    """Normalized representation of an intercepted agent tool call."""

    model_config = ConfigDict(extra="allow")

    action: ActionType
    tool_name: str
    x: int | None = None
    y: int | None = None
    button: str | None = None
    text: str | None = None
    keys: list[str] = Field(default_factory=list)
    command: str | None = None
    raw_arguments: dict[str, Any] = Field(default_factory=dict)

    @property
    def effective_text(self) -> str:
        """Return the primary textual payload for regex policy matching."""
        if self.command is not None:
            return self.command
        if self.text is not None:
            return self.text
        if self.keys:
            return "+".join(self.keys)
        return ""


class ActionContext(BaseModel):
    """Structured OS and UI accessibility context at the action target."""

    app_name: str = ""
    window_title: str = ""
    element_role: str = ""
    element_label: str = ""
    url_domain: str | None = None
    x: int | None = None
    y: int | None = None
    backend: str = "unknown"
    metadata: dict[str, Any] = Field(default_factory=dict)


class RuleMatch(BaseModel):
    """Match criteria for a single policy rule. All specified fields use AND semantics."""

    model_config = ConfigDict(extra="forbid")

    app: str | list[str] | None = None
    domain: str | list[str] | None = None
    element_role: str | list[str] | None = None
    element_label_regex: str | None = None
    window_title_regex: str | None = None
    text_regex: str | None = None
    hotkey: str | list[str] | None = None

    @field_validator("app", "domain", "element_role", "hotkey", mode="before")
    @classmethod
    def _normalize_non_empty_list(cls, value: Any) -> Any:
        if isinstance(value, list) and len(value) == 0:
            raise ValueError("Match list cannot be empty")
        return value


class PolicyRule(BaseModel):
    """A single deterministic firewall rule."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    description: str = ""
    verdict: Verdict
    actions: list[ActionType] | None = None
    match: RuleMatch = Field(default_factory=RuleMatch)
    enabled: bool = True


class PolicyConfig(BaseModel):
    """Top-level schema for policy.yaml."""

    model_config = ConfigDict(extra="forbid")

    version: int = 1
    default_action: Verdict = Verdict.ALLOW
    approval_timeout_seconds: float = Field(default=15.0, gt=0.0, le=300.0)
    rules: list[PolicyRule] = Field(default_factory=list)


class EvaluationResult(BaseModel):
    """Outcome of deterministic policy evaluation."""

    verdict: Verdict
    matched_rule: str | None = None
    reason: str = ""
    is_default: bool = False
    latency_ms: float = 0.0


class ApprovalDecision(BaseModel):
    """Outcome of a Human-in-the-Loop approval prompt."""

    approved: bool
    timed_out: bool = False
    reason: str = ""
    backend: str = "unknown"
    latency_ms: float = 0.0


class AuditRecord(BaseModel):
    """Immutable audit log entry written as one JSON line to audit.jsonl."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )
    action: ActionRequest
    context: ActionContext
    policy_verdict: Verdict
    matched_rule: str | None = None
    reason: str = ""
    approval: ApprovalDecision | None = None
    final_verdict: Verdict
    policy_latency_ms: float = 0.0
    total_latency_ms: float = 0.0
