"""Append-only JSONL audit logger for intercepted agent actions."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from pixelguard.models import ActionContext, ActionRequest, AuditRecord

DEFAULT_AUDIT_LOG_PATH = Path("~/.pixelguard/audit.jsonl")
_SENSITIVE_ROLES = frozenset({"axsecuretextfield", "passwordfield"})


class AuditLogger:
    """Thread-safe append-only JSONL writer for PixelGuard audit records."""

    def __init__(
        self,
        path: str | Path = DEFAULT_AUDIT_LOG_PATH,
        *,
        redact_sensitive: bool = True,
    ) -> None:
        self._path = Path(path).expanduser()
        self._redact_sensitive = redact_sensitive
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def log(self, record: AuditRecord) -> AuditRecord:
        """Sanitize (if sensitive) and append one JSON line to the audit log."""
        safe_record = self._sanitize(record) if self._redact_sensitive else record
        line = safe_record.model_dump_json() + "\n"

        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()

        return safe_record

    def read_recent(self, limit: int = 50) -> list[AuditRecord]:
        """Read up to the last `limit` audit records from disk."""
        if not self._path.is_file():
            return []
        with self._lock:
            lines = self._path.read_text(encoding="utf-8").splitlines()
        recent_lines = lines[-limit:] if limit > 0 else []
        records: list[AuditRecord] = []
        for raw in recent_lines:
            raw = raw.strip()
            if not raw:
                continue
            records.append(AuditRecord.model_validate(json.loads(raw)))
        return records

    @staticmethod
    def _sanitize(record: AuditRecord) -> AuditRecord:
        if not _is_sensitive_context(record.context):
            return record

        action_update: dict[str, object] = {}
        if record.action.text is not None:
            action_update["text"] = "[REDACTED]"
        if "text" in record.action.raw_arguments:
            sanitized_args = dict(record.action.raw_arguments)
            sanitized_args["text"] = "[REDACTED]"
            action_update["raw_arguments"] = sanitized_args

        if not action_update:
            return record

        sanitized_action: ActionRequest = record.action.model_copy(update=action_update)
        return record.model_copy(update={"action": sanitized_action})


def _is_sensitive_context(context: ActionContext) -> bool:
    return context.element_role.lower() in _SENSITIVE_ROLES
