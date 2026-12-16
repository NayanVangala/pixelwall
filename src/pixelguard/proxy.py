"""MCP proxy server and deterministic action interception pipeline."""

from __future__ import annotations

import asyncio
import json
import shlex
import time
from abc import ABC, abstractmethod
from contextlib import AsyncExitStack
from dataclasses import dataclass
from typing import Any

from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

from pixelguard.audit import AuditLogger
from pixelguard.context.base import ContextResolver
from pixelguard.gate import ApprovalGate
from pixelguard.models import (
    ActionContext,
    ActionRequest,
    ActionType,
    ApprovalDecision,
    AuditRecord,
    EvaluationResult,
    Verdict,
)
from pixelguard.policy import PolicyEngine

STANDARD_TOOLS: list[types.Tool] = [
    types.Tool(
        name="click",
        description="Click the mouse at screen coordinates (x, y).",
        inputSchema={
            "type": "object",
            "properties": {
                "x": {"type": "integer", "description": "Horizontal screen coordinate in pixels."},
                "y": {"type": "integer", "description": "Vertical screen coordinate in pixels."},
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                    "default": "left",
                },
            },
            "required": ["x", "y"],
        },
    ),
    types.Tool(
        name="double_click",
        description="Double-click the mouse at screen coordinates (x, y).",
        inputSchema={
            "type": "object",
            "properties": {
                "x": {"type": "integer", "description": "Horizontal screen coordinate in pixels."},
                "y": {"type": "integer", "description": "Vertical screen coordinate in pixels."},
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                    "default": "left",
                },
            },
            "required": ["x", "y"],
        },
    ),
    types.Tool(
        name="type_text",
        description="Type text into the focused element or at optional screen coordinates (x, y).",
        inputSchema={
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text string to type."},
                "x": {"type": "integer", "description": "Optional target X coordinate."},
                "y": {"type": "integer", "description": "Optional target Y coordinate."},
            },
            "required": ["text"],
        },
    ),
    types.Tool(
        name="press_hotkey",
        description="Press a keyboard shortcut combination (e.g. ['cmd', 'c']).",
        inputSchema={
            "type": "object",
            "properties": {
                "keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Ordered list of keys to press simultaneously.",
                },
            },
            "required": ["keys"],
        },
    ),
    types.Tool(
        name="run_command",
        description="Execute a local shell command.",
        inputSchema={
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to execute."},
                "timeout_seconds": {
                    "type": "number",
                    "default": 30,
                    "description": "Command execution timeout in seconds.",
                },
            },
            "required": ["command"],
        },
    ),
]

_TOOL_ALIASES: dict[str, ActionType] = {
    "click": ActionType.CLICK,
    "left_click": ActionType.CLICK,
    "right_click": ActionType.CLICK,
    "middle_click": ActionType.CLICK,
    "mouse_click": ActionType.CLICK,
    "double_click": ActionType.DOUBLE_CLICK,
    "type_text": ActionType.TYPE_TEXT,
    "type": ActionType.TYPE_TEXT,
    "input_text": ActionType.TYPE_TEXT,
    "press_hotkey": ActionType.PRESS_HOTKEY,
    "hotkey": ActionType.PRESS_HOTKEY,
    "press_key": ActionType.PRESS_HOTKEY,
    "key": ActionType.PRESS_HOTKEY,
    "run_command": ActionType.RUN_COMMAND,
    "shell": ActionType.RUN_COMMAND,
    "bash": ActionType.RUN_COMMAND,
    "exec": ActionType.RUN_COMMAND,
    "execute_command": ActionType.RUN_COMMAND,
}


_GUI_ACTIONS = frozenset(
    {ActionType.CLICK, ActionType.DOUBLE_CLICK, ActionType.TYPE_TEXT, ActionType.PRESS_HOTKEY}
)
_CLICK_ACTIONS = frozenset({ActionType.CLICK, ActionType.DOUBLE_CLICK})


def _extract_xy(arguments: dict[str, Any]) -> tuple[int | None, int | None]:
    x = arguments.get("x")
    y = arguments.get("y")
    if x is None or y is None:
        coord = arguments.get("coordinate") or arguments.get("coordinates")
        if isinstance(coord, (list, tuple)) and len(coord) == 2:
            x, y = coord[0], coord[1]
    try:
        ix = round(float(x)) if x is not None else None
        iy = round(float(y)) if y is not None else None
    except (TypeError, ValueError):
        return None, None
    return ix, iy


def normalize_action_request(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
) -> ActionRequest:
    """Normalize standard or third-party computer-use MCP tool arguments into ActionRequest."""
    args = dict(arguments or {})
    normalized_name = tool_name.strip().lower()

    # Support Anthropic-style multiplexed `computer` tool calls (`{"action": "left_click", ...}`).
    if normalized_name == "computer" and isinstance(args.get("action"), str):
        action_type = _TOOL_ALIASES.get(args["action"].strip().lower(), ActionType.CUSTOM)
    else:
        action_type = _TOOL_ALIASES.get(normalized_name, ActionType.CUSTOM)

    x, y = _extract_xy(args)
    button = args.get("button")
    if button is None and normalized_name in ("right_click", "middle_click"):
        button = normalized_name.split("_", 1)[0]

    text_val = args.get("text")
    text = str(text_val) if text_val is not None else None

    cmd_val = args.get("command") or args.get("cmd")
    command = str(cmd_val) if cmd_val is not None else None

    keys_raw = args.get("keys") or args.get("hotkey") or args.get("key")
    # Anthropic `computer` tool sends key presses as {"action": "key", "text": "cmd+Return"}.
    if not keys_raw and action_type == ActionType.PRESS_HOTKEY and text:
        keys_raw = text
    keys: list[str] = []
    if isinstance(keys_raw, list):
        keys = [str(k) for k in keys_raw]
    elif isinstance(keys_raw, str) and keys_raw.strip():
        keys = [part.strip() for part in keys_raw.split("+") if part.strip()]

    return ActionRequest(
        action=action_type,
        tool_name=tool_name,
        x=x,
        y=y,
        button=str(button) if button is not None else None,
        text=text,
        keys=keys,
        command=command,
        raw_arguments=args,
    )


@dataclass(frozen=True)
class InterceptOutcome:
    """Full result of running an action through context resolution, policy, gate, and audit."""

    allowed: bool
    action: ActionRequest
    context: ActionContext
    evaluation: EvaluationResult
    approval: ApprovalDecision | None
    audit_record: AuditRecord

    def to_error_payload(self) -> dict[str, Any]:
        """Return a structured error dictionary for agents when an action is blocked."""
        error_code = "POLICY_BLOCKED"
        reason = self.evaluation.reason
        timed_out = False

        if self.approval is not None and not self.approval.approved:
            timed_out = self.approval.timed_out
            error_code = "APPROVAL_TIMEOUT" if timed_out else "APPROVAL_DENIED"
            reason = self.approval.reason or reason

        return {
            "blocked": True,
            "error": error_code,
            "verdict": self.audit_record.final_verdict.value,
            "policy_verdict": self.evaluation.verdict.value,
            "rule": self.evaluation.matched_rule or "default_action",
            "reason": reason,
            "timed_out": timed_out,
            "context": {
                "app_name": self.context.app_name,
                "window_title": self.context.window_title,
                "element_role": self.context.element_role,
                "element_label": self.context.element_label,
                "url_domain": self.context.url_domain,
                "x": self.context.x,
                "y": self.context.y,
            },
        }


class PolicyBlockedError(RuntimeError):
    """Raised when PixelGuard blocks an MCP tool call."""

    def __init__(self, outcome: InterceptOutcome) -> None:
        self.outcome = outcome
        self.payload = outcome.to_error_payload()
        super().__init__(json.dumps(self.payload, ensure_ascii=False))


class PixelGuardInterceptor:
    """Core deterministic interception pipeline decoupled from MCP transport."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        context_resolver: ContextResolver,
        approval_gate: ApprovalGate,
        audit_logger: AuditLogger,
        approval_timeout_seconds: float | None = None,
    ) -> None:
        self._policy = policy_engine
        self._resolver = context_resolver
        self._gate = approval_gate
        self._audit = audit_logger
        self._timeout = (
            approval_timeout_seconds
            if approval_timeout_seconds is not None
            else policy_engine.config.approval_timeout_seconds
        )

    async def inspect(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        use_cursor: bool = False,
    ) -> InterceptOutcome:
        """Resolve OS context, evaluate policy, run approval gate if needed, and log audit.

        ``use_cursor`` resolves the UI element under the live mouse cursor instead of the
        tool's (x, y). Needed when the downstream server rescales coordinates.
        """
        total_start = time.perf_counter()
        action = normalize_action_request(tool_name, arguments)

        # Clicks without coordinates (Anthropic-style mouse_move then left_click) land at the
        # cursor, so that is the element to check, not the focused one.
        rx, ry = action.x, action.y
        if use_cursor or (action.action in _CLICK_ACTIONS and rx is None):
            cursor = self._resolver.cursor_position()
            if cursor is not None:
                rx, ry = cursor

        # Resolve OS UI context at (x, y) or focused window.
        context = self._resolver.resolve(rx, ry)

        # Fail closed: without Accessibility permission the element role, label and domain
        # come back empty, so password-field / pay-button / send rules would silently not match.
        if action.action in _GUI_ACTIONS and context.metadata.get("accessibility_trusted") is False:
            evaluation = EvaluationResult(
                verdict=Verdict.DENY,
                matched_rule="accessibility_not_trusted",
                reason=(
                    "PixelGuard lacks macOS Accessibility permission, so it cannot see the UI "
                    "element under this action. Grant it in System Settings > Privacy & "
                    "Security > Accessibility for the app running pixelguard."
                ),
            )
        else:
            # Deterministic sub-millisecond policy evaluation.
            evaluation = self._policy.evaluate(action, context)

        approval: ApprovalDecision | None = None
        if evaluation.verdict == Verdict.ALLOW:
            final_verdict = Verdict.ALLOW
            allowed = True
        elif evaluation.verdict == Verdict.DENY:
            final_verdict = Verdict.DENY
            allowed = False
        else:
            approval = await self._gate.request_approval(
                action=action,
                context=context,
                evaluation=evaluation,
                timeout_seconds=self._timeout,
            )
            allowed = approval.approved
            final_verdict = Verdict.ALLOW if allowed else Verdict.DENY

        total_ms = round((time.perf_counter() - total_start) * 1000.0, 4)

        record = AuditRecord(
            action=action,
            context=context,
            policy_verdict=evaluation.verdict,
            matched_rule=evaluation.matched_rule,
            reason=(
                approval.reason
                if approval is not None and not approval.approved
                else evaluation.reason
            ),
            approval=approval,
            final_verdict=final_verdict,
            policy_latency_ms=evaluation.latency_ms,
            total_latency_ms=total_ms,
        )
        logged_record = self._audit.log(record)

        return InterceptOutcome(
            allowed=allowed,
            action=action,
            context=context,
            evaluation=evaluation,
            approval=approval,
            audit_record=logged_record,
        )


class ActionExecutor(ABC):
    """Downstream executor invoked only after PixelGuard allows an action."""

    @abstractmethod
    async def list_tools(self) -> list[types.Tool]:
        """Return MCP tools exposed to the upstream AI agent."""

    @abstractmethod
    async def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
        """Execute an allowed tool call and return MCP content blocks."""


class DryRunExecutor(ActionExecutor):
    """Safe default executor that acknowledges allowed calls without modifying the OS."""

    async def list_tools(self) -> list[types.Tool]:
        return list(STANDARD_TOOLS)

    async def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
        payload = {
            "ok": True,
            "mode": "dry_run",
            "tool": tool_name,
            "arguments": arguments,
        }
        return [types.TextContent(type="text", text=json.dumps(payload))]


class LocalOSExecutor(ActionExecutor):
    """Minimal local executor for standalone usage (opt-in via --execute-local)."""

    async def list_tools(self) -> list[types.Tool]:
        return list(STANDARD_TOOLS)

    async def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
        action = normalize_action_request(tool_name, arguments)
        if action.action == ActionType.RUN_COMMAND and action.command:
            timeout = float(arguments.get("timeout_seconds", 30.0))
            proc = await asyncio.create_subprocess_exec(
                "/bin/sh",
                "-c",
                action.command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                return [
                    types.TextContent(
                        type="text",
                        text=json.dumps({"ok": False, "error": f"Command timed out after {timeout}s"}),
                    )
                ]
            return [
                types.TextContent(
                    type="text",
                    text=json.dumps(
                        {
                            "ok": proc.returncode == 0,
                            "returncode": proc.returncode,
                            "stdout": stdout_b.decode("utf-8", errors="replace"),
                            "stderr": stderr_b.decode("utf-8", errors="replace"),
                        }
                    ),
                )
            ]

        return [
            types.TextContent(
                type="text",
                text=json.dumps(
                    {
                        "ok": False,
                        "error": (
                            f"Standalone GUI execution for '{tool_name}' requires a downstream "
                            "computer-use MCP server via --downstream."
                        ),
                    }
                ),
            )
        ]


class DownstreamMCPExecutor(ActionExecutor):
    """Forwards allowed tool calls transparently to a downstream MCP ClientSession."""

    def __init__(self, session: ClientSession) -> None:
        self._session = session

    async def list_tools(self) -> list[types.Tool]:
        result = await self._session.list_tools()
        return list(result.tools)

    async def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
        result = await self._session.call_tool(tool_name, arguments)
        is_error = bool(getattr(result, "is_error", getattr(result, "isError", False)))
        if is_error:
            error_texts = [
                block.text for block in result.content if isinstance(block, types.TextContent)
            ]
            raise RuntimeError("\n".join(error_texts) or f"Downstream tool '{tool_name}' failed")
        return list(result.content)


class PixelGuardMCPProxy:
    """MCP server that intercepts computer-use tool calls before forwarding execution."""

    def __init__(
        self,
        *,
        interceptor: PixelGuardInterceptor,
        executor: ActionExecutor | None = None,
        downstream_command: str | list[str] | None = None,
        server_name: str = "pixelguard",
    ) -> None:
        self._interceptor = interceptor
        self._executor: ActionExecutor = executor or DryRunExecutor()
        self._downstream_command = downstream_command
        self._server = self._build_server(server_name)
        # One action at a time: while an approval dialog is open, a parallel tool call
        # (e.g. pressing Enter) must not run and approve the dialog on the agent's behalf.
        self._lock = asyncio.Lock()

    @property
    def server(self) -> Server:
        return self._server

    def _build_server(self, server_name: str) -> Server:
        # MCP Python SDK v1 exposes decorator registration on Server; v2 takes handlers in __init__.
        if hasattr(Server, "list_tools") and hasattr(Server, "call_tool"):
            server = Server(server_name)

            @server.list_tools()  # type: ignore[attr-defined]
            async def _v1_list_tools() -> list[types.Tool]:
                return await self._executor.list_tools()

            @server.call_tool()  # type: ignore[attr-defined]
            async def _v1_call_tool(
                name: str,
                arguments: dict[str, Any] | None,
            ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
                return await self.handle_tool_call(name, arguments)

            return server

        async def _v2_list_tools(
            _ctx: Any,
            _params: types.PaginatedRequestParams | None,
        ) -> types.ListToolsResult:
            tools = await self._executor.list_tools()
            return types.ListToolsResult(tools=tools)

        async def _v2_call_tool(
            _ctx: Any,
            params: types.CallToolRequestParams,
        ) -> types.CallToolResult:
            try:
                content = await self.handle_tool_call(params.name, params.arguments)
                return types.CallToolResult(content=content, is_error=False)
            except PolicyBlockedError as exc:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=str(exc))],
                    is_error=True,
                )
            except Exception as exc:  # noqa: BLE001 - downstream failure must not kill the proxy
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=f"{type(exc).__name__}: {exc}")],
                    is_error=True,
                )

        return Server(
            server_name,
            on_list_tools=_v2_list_tools,
            on_call_tool=_v2_call_tool,
        )

    async def handle_tool_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
        """Inspect a tool call through PixelGuard and execute only if allowed."""
        args = dict(arguments or {})
        async with self._lock:
            action = normalize_action_request(name, args)
            use_cursor = False
            # Anthropic-style `computer` servers rescale coordinates from screenshot space to
            # screen space (computer-use-mcp: ~1.26x on a 1710px-wide Mac). Move the mouse
            # first, then check the element actually under the cursor.
            if (
                name.strip().lower() == "computer"
                and action.action in _CLICK_ACTIONS
                and action.x is not None
                and isinstance(self._executor, DownstreamMCPExecutor)
            ):
                move = {"action": "mouse_move", "coordinate": args.get("coordinate")}
                await self._executor.execute(name, move)
                use_cursor = True
            outcome = await self._interceptor.inspect(name, args, use_cursor=use_cursor)
            if not outcome.allowed:
                raise PolicyBlockedError(outcome)
            return await self._executor.execute(name, args)

    async def run_stdio(self) -> None:
        """Start the PixelGuard MCP proxy over stdio (with optional downstream MCP child)."""
        async with AsyncExitStack() as stack:
            if self._downstream_command:
                parts = (
                    shlex.split(self._downstream_command)
                    if isinstance(self._downstream_command, str)
                    else list(self._downstream_command)
                )
                if not parts:
                    raise ValueError("Downstream MCP command cannot be empty.")
                params = StdioServerParameters(command=parts[0], args=parts[1:])
                read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
                downstream_session = await stack.enter_async_context(
                    ClientSession(read_stream, write_stream)
                )
                await downstream_session.initialize()
                self._executor = DownstreamMCPExecutor(downstream_session)

            read_in, write_out = await stack.enter_async_context(stdio_server())
            init_options = self._server.create_initialization_options()
            await self._server.run(read_in, write_out, init_options)
