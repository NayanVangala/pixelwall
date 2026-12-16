"""Human-in-the-Loop native approval gate for REQUIRE_APPROVAL verdicts."""

from __future__ import annotations

import asyncio
import math
import os
import shutil
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable

from pixelguard.models import (
    ActionContext,
    ActionRequest,
    ApprovalDecision,
    EvaluationResult,
)

_SENSITIVE_ROLES = frozenset({"axsecuretextfield", "passwordfield"})

_MACOS_DIALOG_APPLESCRIPT = """
on run argv
    set dlgTitle to item 1 of argv
    set dlgMessage to item 2 of argv
    set timeoutSec to (item 3 of argv) as integer
    set dialogResult to display dialog dlgMessage with title dlgTitle buttons {"Deny", "Approve"} default button "Approve" cancel button "Deny" with icon caution giving up after timeoutSec
    if gave up of dialogResult then
        return "TIMEOUT"
    else if button returned of dialogResult is "Approve" then
        return "APPROVE"
    else
        return "DENY"
    end if
end run
""".strip()


def _truncate(text: str, limit: int = 120) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def format_approval_details(
    action: ActionRequest,
    context: ActionContext,
    evaluation: EvaluationResult,
    timeout_seconds: float,
) -> tuple[str, str]:
    """Build a concise, high-signal title and body for native approval prompts."""
    title = f"PixelGuard Approval Required ({evaluation.matched_rule or 'policy'})"

    coords = (
        f"({action.x}, {action.y})"
        if action.x is not None and action.y is not None
        else "focused window"
    )

    is_sensitive = context.element_role.lower() in _SENSITIVE_ROLES
    payload_line = ""
    if action.command:
        payload_line = f"Command: {_truncate(action.command)}"
    elif action.text is not None:
        shown = "[REDACTED]" if is_sensitive else _truncate(action.text)
        payload_line = f"Text: {shown}"
    elif action.keys:
        payload_line = f"Hotkey: {'+'.join(action.keys)}"

    lines = [
        f"Action: {action.action.value} @ {coords}",
    ]
    if payload_line:
        lines.append(payload_line)

    lines.extend(
        [
            f"App: {context.app_name or '<unknown>'}",
            f"Window: {_truncate(context.window_title) or '<unknown>'}",
        ]
    )
    if context.url_domain:
        lines.append(f"Domain: {context.url_domain}")

    element_desc = context.element_label or "<unlabeled>"
    if context.element_role:
        element_desc = f"{element_desc} [{context.element_role}]"
    lines.append(f"Element: {_truncate(element_desc)}")
    lines.append(f"Rule: {evaluation.matched_rule or 'default_action'}")
    if evaluation.reason:
        lines.append(f"Reason: {_truncate(evaluation.reason, 160)}")
    lines.append("")
    lines.append(
        f"Approve (Enter) or Deny (Esc). Auto-denies in {math.ceil(timeout_seconds)}s."
    )
    return title, "\n".join(lines)


class ApprovalGate(ABC):
    """Interface for pausing execution and requesting human approval."""

    @property
    @abstractmethod
    def backend_name(self) -> str:
        """Identifier of the approval gate implementation."""

    @abstractmethod
    async def request_approval(
        self,
        action: ActionRequest,
        context: ActionContext,
        evaluation: EvaluationResult,
        timeout_seconds: float = 15.0,
    ) -> ApprovalDecision:
        """Prompt a human operator for approval and return a structured decision."""


class MacOSApprovalGate(ApprovalGate):
    """Fast native macOS alert via osascript (zero shell/AppleScript injection)."""

    @property
    def backend_name(self) -> str:
        return "macos_osascript"

    async def request_approval(
        self,
        action: ActionRequest,
        context: ActionContext,
        evaluation: EvaluationResult,
        timeout_seconds: float = 15.0,
    ) -> ApprovalDecision:
        start = time.perf_counter()
        if sys.platform != "darwin" or not shutil.which("osascript"):
            return ApprovalDecision(
                approved=False,
                timed_out=False,
                reason="osascript is unavailable on this platform (fail-closed)",
                backend=self.backend_name,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
            )

        title, body = format_approval_details(action, context, evaluation, timeout_seconds)
        timeout_int = max(1, math.ceil(timeout_seconds))

        proc = await asyncio.create_subprocess_exec(
            "osascript",
            "-e",
            _MACOS_DIALOG_APPLESCRIPT,
            "--",
            title,
            body,
            str(timeout_int),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=timeout_seconds + 2.0,
            )
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return ApprovalDecision(
                approved=False,
                timed_out=True,
                reason=f"Approval timed out after {timeout_seconds:.0f}s",
                backend=self.backend_name,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
            )

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        stdout_text = stdout_bytes.decode("utf-8", errors="replace").strip()
        stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()

        if proc.returncode == 0 and stdout_text == "APPROVE":
            return ApprovalDecision(
                approved=True,
                timed_out=False,
                reason="Approved by human operator",
                backend=self.backend_name,
                latency_ms=elapsed_ms,
            )
        if stdout_text == "TIMEOUT":
            return ApprovalDecision(
                approved=False,
                timed_out=True,
                reason=f"Approval timed out after {timeout_seconds:.0f}s",
                backend=self.backend_name,
                latency_ms=elapsed_ms,
            )
        # Cancel button (Esc) exits with code 1 and AppleScript error -128.
        if "-128" in stderr_text or stdout_text == "DENY":
            return ApprovalDecision(
                approved=False,
                timed_out=False,
                reason="Denied by human operator",
                backend=self.backend_name,
                latency_ms=elapsed_ms,
            )
        return ApprovalDecision(
            approved=False,
            timed_out=False,
            reason=f"Approval dialog failed (fail-closed): {stderr_text or stdout_text}",
            backend=self.backend_name,
            latency_ms=elapsed_ms,
        )


class TkinterApprovalGate(ApprovalGate):
    """Cross-platform lightweight Tkinter popup with Enter/Esc bindings and countdown."""

    @property
    def backend_name(self) -> str:
        return "tkinter"

    async def request_approval(
        self,
        action: ActionRequest,
        context: ActionContext,
        evaluation: EvaluationResult,
        timeout_seconds: float = 15.0,
    ) -> ApprovalDecision:
        start = time.perf_counter()
        title, body = format_approval_details(action, context, evaluation, timeout_seconds)
        try:
            decision = await asyncio.wait_for(
                asyncio.to_thread(self._show_dialog_sync, title, body, timeout_seconds),
                timeout=timeout_seconds + 2.0,
            )
        except TimeoutError:
            return ApprovalDecision(
                approved=False,
                timed_out=True,
                reason=f"Approval timed out after {timeout_seconds:.0f}s",
                backend=self.backend_name,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
            )
        except Exception as exc:  # noqa: BLE001
            return ApprovalDecision(
                approved=False,
                timed_out=False,
                reason=f"Tkinter dialog unavailable (fail-closed): {exc}",
                backend=self.backend_name,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
            )
        return decision.model_copy(
            update={"latency_ms": round((time.perf_counter() - start) * 1000.0, 2)}
        )

    def _show_dialog_sync(
        self,
        title: str,
        body: str,
        timeout_seconds: float,
    ) -> ApprovalDecision:
        import tkinter as tk

        result: dict[str, object] = {
            "approved": False,
            "timed_out": False,
            "reason": "Denied by human operator",
        }

        root = tk.Tk()
        root.title(title)
        root.resizable(False, False)
        root.attributes("-topmost", True)
        root.configure(bg="#18181b", padx=20, pady=16)

        header = tk.Label(
            root,
            text="PixelGuard Security Gate",
            font=("Helvetica", 13, "bold"),
            fg="#fbbf24",
            bg="#18181b",
            anchor="w",
        )
        header.pack(fill="x", pady=(0, 8))

        info = tk.Label(
            root,
            text=body,
            justify="left",
            font=("Menlo", 11),
            fg="#f4f4f5",
            bg="#18181b",
            wraplength=480,
            anchor="w",
        )
        info.pack(fill="x", pady=(0, 12))

        remaining = [max(1, math.ceil(timeout_seconds))]
        countdown_var = tk.StringVar(value=f"Auto-deny in {remaining[0]}s")
        countdown_label = tk.Label(
            root,
            textvariable=countdown_var,
            font=("Helvetica", 10),
            fg="#a1a1aa",
            bg="#18181b",
            anchor="w",
        )
        countdown_label.pack(fill="x", pady=(0, 12))

        def on_approve(_event: object = None) -> None:
            result["approved"] = True
            result["timed_out"] = False
            result["reason"] = "Approved by human operator"
            root.destroy()

        def on_deny(_event: object = None) -> None:
            result["approved"] = False
            result["timed_out"] = False
            result["reason"] = "Denied by human operator"
            root.destroy()

        def on_timeout() -> None:
            result["approved"] = False
            result["timed_out"] = True
            result["reason"] = f"Approval timed out after {timeout_seconds:.0f}s"
            root.destroy()

        def tick() -> None:
            remaining[0] -= 1
            if remaining[0] <= 0:
                on_timeout()
                return
            countdown_var.set(f"Auto-deny in {remaining[0]}s")
            root.after(1000, tick)

        btn_frame = tk.Frame(root, bg="#18181b")
        btn_frame.pack(fill="x")

        deny_btn = tk.Button(
            btn_frame,
            text="Deny (Esc)",
            command=on_deny,
            width=16,
            bg="#dc2626",
            fg="#ffffff",
        )
        deny_btn.pack(side="left", padx=(0, 8))

        approve_btn = tk.Button(
            btn_frame,
            text="Approve (Enter)",
            command=on_approve,
            width=18,
            bg="#16a34a",
            fg="#ffffff",
        )
        approve_btn.pack(side="right")

        root.bind("<Return>", on_approve)
        root.bind("<Escape>", on_deny)
        root.protocol("WM_DELETE_WINDOW", on_deny)
        root.after(1000, tick)
        root.lift()
        root.focus_force()
        root.mainloop()

        return ApprovalDecision(
            approved=bool(result["approved"]),
            timed_out=bool(result["timed_out"]),
            reason=str(result["reason"]),
            backend=self.backend_name,
        )


class AutoApprovalGate(ApprovalGate):
    """Deterministic approval gate for CI, tests, and fail-closed headless servers."""

    def __init__(
        self,
        *,
        approve: bool = False,
        timed_out: bool = False,
        reason: str | None = None,
    ) -> None:
        self._approve = approve
        self._timed_out = timed_out
        self._reason = reason or (
            "Auto-approved by test gate"
            if approve
            else ("Approval timed out" if timed_out else "Auto-denied (fail-closed)")
        )

    @property
    def backend_name(self) -> str:
        return "auto_approve" if self._approve else "auto_deny"

    async def request_approval(
        self,
        action: ActionRequest,
        context: ActionContext,
        evaluation: EvaluationResult,
        timeout_seconds: float = 15.0,
    ) -> ApprovalDecision:
        return ApprovalDecision(
            approved=self._approve,
            timed_out=self._timed_out,
            reason=self._reason,
            backend=self.backend_name,
            latency_ms=0.0,
        )


class CallbackApprovalGate(ApprovalGate):
    """Wraps a custom async or sync callback for unit tests and custom UIs."""

    def __init__(
        self,
        callback: Callable[
            [ActionRequest, ActionContext, EvaluationResult, float],
            ApprovalDecision | Awaitable[ApprovalDecision],
        ],
    ) -> None:
        self._callback = callback

    @property
    def backend_name(self) -> str:
        return "callback"

    async def request_approval(
        self,
        action: ActionRequest,
        context: ActionContext,
        evaluation: EvaluationResult,
        timeout_seconds: float = 15.0,
    ) -> ApprovalDecision:
        outcome = self._callback(action, context, evaluation, timeout_seconds)
        if asyncio.iscoroutine(outcome) or isinstance(outcome, Awaitable):
            return await outcome
        return outcome


def create_approval_gate(mode: str = "auto") -> ApprovalGate:
    """Create the best native approval gate for the current OS or requested mode."""
    normalized = mode.strip().lower()
    if normalized == "macos":
        return MacOSApprovalGate()
    if normalized == "tkinter":
        return TkinterApprovalGate()
    if normalized == "deny":
        return AutoApprovalGate(approve=False, reason="Gate configured to fail-closed deny")
    if normalized == "approve":
        return AutoApprovalGate(approve=True, reason="Gate configured to auto-approve")
    if normalized != "auto":
        raise ValueError(
            f"Unknown gate mode '{mode}'. Expected one of: auto, macos, tkinter, deny, approve."
        )

    if sys.platform == "darwin" and shutil.which("osascript"):
        return MacOSApprovalGate()
    if sys.platform == "win32" or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return TkinterApprovalGate()
    return AutoApprovalGate(
        approve=False,
        reason="No GUI display available for native approval prompt (fail-closed)",
    )
