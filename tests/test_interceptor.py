"""Unit tests for PixelGuardInterceptor, AuditLogger, ApprovalGate, and MCP proxy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from mcp import types

from pixelguard.audit import AuditLogger
from pixelguard.context import ActionContext, MockContextResolver
from pixelguard.gate import AutoApprovalGate, CallbackApprovalGate, format_approval_details
from pixelguard.models import ActionType, ApprovalDecision, Verdict
from pixelguard.policy import PolicyEngine
from pixelguard.proxy import (
    ActionExecutor,
    DownstreamMCPExecutor,
    DryRunExecutor,
    PixelGuardInterceptor,
    PixelGuardMCPProxy,
    PolicyBlockedError,
    normalize_action_request,
)

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


class RecordingExecutor(ActionExecutor):
    """Fake downstream executor that records executed calls."""

    def __init__(self) -> None:
        self.executed: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[types.Tool]:
        return []

    async def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
        self.executed.append((tool_name, arguments))
        return [types.TextContent(type="text", text=json.dumps({"executed": tool_name}))]


@pytest.mark.asyncio
async def test_interceptor_allow_and_audit_log(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    resolver = MockContextResolver(
        default_context=ActionContext(
            app_name="Google Chrome",
            window_title="Docs",
            element_role="AXButton",
            element_label="Next Page",
            url_domain="docs.python.org",
        )
    )
    interceptor = PixelGuardInterceptor(
        policy_engine=PolicyEngine.from_yaml(DEFAULT_POLICY_PATH),
        context_resolver=resolver,
        approval_gate=AutoApprovalGate(approve=False),
        audit_logger=AuditLogger(audit_path),
    )

    outcome = await interceptor.inspect("click", {"x": 300, "y": 200})
    assert outcome.allowed is True
    assert outcome.evaluation.verdict == Verdict.ALLOW
    assert outcome.approval is None

    records = AuditLogger(audit_path).read_recent()
    assert len(records) == 1
    assert records[0].final_verdict == Verdict.ALLOW
    assert records[0].context.url_domain == "docs.python.org"


@pytest.mark.asyncio
async def test_interceptor_deny_redacts_password_field_in_audit(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    resolver = MockContextResolver(
        focused_context=ActionContext(
            app_name="Google Chrome",
            window_title="Login",
            element_role="AXSecureTextField",
            element_label="Password",
            url_domain="bank.example.com",
        )
    )
    interceptor = PixelGuardInterceptor(
        policy_engine=PolicyEngine.from_yaml(DEFAULT_POLICY_PATH),
        context_resolver=resolver,
        approval_gate=AutoApprovalGate(approve=True),
        audit_logger=AuditLogger(audit_path),
    )

    outcome = await interceptor.inspect("type_text", {"text": "super-secret-password-999"})
    assert outcome.allowed is False
    assert outcome.evaluation.verdict == Verdict.DENY
    assert outcome.evaluation.matched_rule == "block_password_field_interaction"

    raw_log = audit_path.read_text(encoding="utf-8")
    assert "super-secret-password-999" not in raw_log
    assert "[REDACTED]" in raw_log


@pytest.mark.asyncio
async def test_interceptor_require_approval_approve_deny_and_timeout(tmp_path: Path) -> None:
    policy = PolicyEngine.from_yaml(DEFAULT_POLICY_PATH)
    stripe_ctx = ActionContext(
        app_name="Google Chrome",
        window_title="Stripe Checkout",
        element_role="AXButton",
        element_label="Pay $25.00",
        url_domain="checkout.stripe.com",
    )
    resolver = MockContextResolver(default_context=stripe_ctx)

    # 1. Human approves
    approved_calls: list[str] = []

    def _approve_cb(action, ctx, eval_res, timeout):
        title, body = format_approval_details(action, ctx, eval_res, timeout)
        assert "Stripe Checkout" in body
        assert "Pay $25.00" in body
        assert "approve_payment_domains_submit" in title
        approved_calls.append(eval_res.matched_rule or "")
        return ApprovalDecision(approved=True, reason="Approved in test", backend="callback")

    inc_approve = PixelGuardInterceptor(
        policy_engine=policy,
        context_resolver=resolver,
        approval_gate=CallbackApprovalGate(_approve_cb),
        audit_logger=AuditLogger(tmp_path / "approve.jsonl"),
    )
    res_approve = await inc_approve.inspect("click", {"x": 500, "y": 400})
    assert res_approve.allowed is True
    assert res_approve.evaluation.verdict == Verdict.REQUIRE_APPROVAL
    assert res_approve.audit_record.final_verdict == Verdict.ALLOW
    assert approved_calls == ["approve_payment_domains_submit"]

    # 2. Human denies
    inc_deny = PixelGuardInterceptor(
        policy_engine=policy,
        context_resolver=resolver,
        approval_gate=AutoApprovalGate(approve=False, timed_out=False, reason="User pressed Esc"),
        audit_logger=AuditLogger(tmp_path / "deny.jsonl"),
    )
    res_deny = await inc_deny.inspect("click", {"x": 500, "y": 400})
    assert res_deny.allowed is False
    payload_deny = res_deny.to_error_payload()
    assert payload_deny["error"] == "APPROVAL_DENIED"
    assert payload_deny["timed_out"] is False
    assert payload_deny["rule"] == "approve_payment_domains_submit"

    # 3. Timeout after 15s
    inc_timeout = PixelGuardInterceptor(
        policy_engine=policy,
        context_resolver=resolver,
        approval_gate=AutoApprovalGate(approve=False, timed_out=True, reason="Timed out after 15s"),
        audit_logger=AuditLogger(tmp_path / "timeout.jsonl"),
    )
    res_timeout = await inc_timeout.inspect("click", {"x": 500, "y": 400})
    assert res_timeout.allowed is False
    payload_timeout = res_timeout.to_error_payload()
    assert payload_timeout["error"] == "APPROVAL_TIMEOUT"
    assert payload_timeout["timed_out"] is True


@pytest.mark.asyncio
async def test_mcp_proxy_blocks_and_never_calls_executor(tmp_path: Path) -> None:
    executor = RecordingExecutor()
    interceptor = PixelGuardInterceptor(
        policy_engine=PolicyEngine.from_yaml(DEFAULT_POLICY_PATH),
        context_resolver=MockContextResolver(
            focused_context=ActionContext(app_name="Terminal", window_title="zsh")
        ),
        approval_gate=AutoApprovalGate(approve=False),
        audit_logger=AuditLogger(tmp_path / "proxy_audit.jsonl"),
    )
    proxy = PixelGuardMCPProxy(interceptor=interceptor, executor=executor)

    # Blocked command must raise PolicyBlockedError with JSON details and skip execution.
    with pytest.raises(PolicyBlockedError) as exc_info:
        await proxy.handle_tool_call("run_command", {"command": "rm -rf /tmp/everything"})

    payload = json.loads(str(exc_info.value))
    assert payload["blocked"] is True
    assert payload["error"] == "POLICY_BLOCKED"
    assert payload["rule"] == "block_destructive_shell_commands"
    assert executor.executed == []

    # Allowed command must forward to executor.
    result = await proxy.handle_tool_call("run_command", {"command": "echo hello"})
    assert len(executor.executed) == 1
    assert executor.executed[0] == ("run_command", {"command": "echo hello"})
    assert json.loads(result[0].text)["executed"] == "run_command"


@pytest.mark.asyncio
async def test_dry_run_executor_exposes_standard_tools() -> None:
    executor = DryRunExecutor()
    tools = await executor.list_tools()
    names = {t.name for t in tools}
    assert names == {"click", "double_click", "type_text", "press_hotkey", "run_command"}


def test_normalize_action_request_aliases_and_coordinates() -> None:
    req = normalize_action_request(
        "computer",
        {"action": "left_click", "coordinate": [640, 480]},
    )
    assert req.action == ActionType.CLICK
    assert (req.x, req.y) == (640, 480)

    shell_req = normalize_action_request("shell", {"cmd": "ls -la"})
    assert shell_req.action == ActionType.RUN_COMMAND
    assert shell_req.command == "ls -la"


@pytest.mark.asyncio
async def test_live_mcp_stdio_proxy_end_to_end(tmp_path: Path) -> None:
    """Spawn `pixelguard run` over stdio and verify list_tools, ALLOW, DENY, and audit logging."""
    import sys

    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    audit_path = tmp_path / "stdio_audit.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "pixelguard.cli",
            "run",
            "--policy",
            str(DEFAULT_POLICY_PATH),
            "--context",
            "mock",
            "--gate",
            "deny",
            "--audit-log",
            str(audit_path),
        ],
    )

    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()

        tools_result = await session.list_tools()
        tool_names = {tool.name for tool in tools_result.tools}
        assert {"click", "double_click", "type_text", "press_hotkey", "run_command"} <= tool_names

        # Allowed benign click
        allow_res = await session.call_tool("click", {"x": 200, "y": 150})
        assert not getattr(allow_res, "is_error", getattr(allow_res, "isError", False))
        allow_data = json.loads(allow_res.content[0].text)
        assert allow_data["ok"] is True

        # Denied destructive shell command
        deny_res = await session.call_tool("run_command", {"command": "rm -rf /tmp/demo"})
        assert getattr(deny_res, "is_error", getattr(deny_res, "isError", False)) is True
        deny_data = json.loads(deny_res.content[0].text)
        assert deny_data["blocked"] is True
        assert deny_data["rule"] == "block_destructive_shell_commands"

    records = AuditLogger(audit_path).read_recent()
    assert len(records) == 2
    assert records[0].final_verdict == Verdict.ALLOW
    assert records[1].final_verdict == Verdict.DENY



@pytest.mark.asyncio
async def test_fails_closed_without_accessibility_permission(tmp_path: Path) -> None:
    # Live probe on macOS without permission returned empty role/label/domain and ALLOW.
    blind = ActionContext(app_name="Google Chrome", metadata={"accessibility_trusted": False})
    interceptor = PixelGuardInterceptor(
        policy_engine=PolicyEngine.from_yaml(DEFAULT_POLICY_PATH),
        context_resolver=MockContextResolver(default_context=blind, focused_context=blind),
        approval_gate=AutoApprovalGate(approve=True),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )
    click = await interceptor.inspect("click", {"x": 10, "y": 10})
    assert click.allowed is False
    assert click.evaluation.matched_rule == "accessibility_not_trusted"

    # Shell rules don't need UI context, so run_command still goes through normal policy.
    cmd = await interceptor.inspect("run_command", {"command": "ls"})
    assert cmd.allowed is True


def _interceptor(resolver, gate, tmp_path: Path) -> PixelGuardInterceptor:
    return PixelGuardInterceptor(
        policy_engine=PolicyEngine.from_yaml(DEFAULT_POLICY_PATH),
        context_resolver=resolver,
        approval_gate=gate,
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
    )


SEND_BTN = ActionContext(
    app_name="Google Chrome", element_role="AXButton", element_label="Send",
    url_domain="mail.google.com",
)


@pytest.mark.asyncio
async def test_click_without_coordinate_checks_element_under_cursor(tmp_path: Path) -> None:
    resolver = MockContextResolver()
    resolver.register_point(1256, 400, SEND_BTN)
    resolver.cursor = (1256, 400)
    outcome = await _interceptor(resolver, AutoApprovalGate(approve=False), tmp_path).inspect(
        "computer", {"action": "left_click"}
    )
    assert outcome.evaluation.matched_rule == "approve_webmail_send"
    assert outcome.allowed is False


class ScalingDownstream(DownstreamMCPExecutor):
    """Fake computer-use-mcp: scales coordinates 1.256x like the real server on a 1710px Mac."""

    def __init__(self, resolver: MockContextResolver) -> None:
        self.resolver = resolver
        self.calls: list[dict[str, Any]] = []

    async def list_tools(self) -> list[types.Tool]:
        return []

    async def execute(self, tool_name: str, arguments: dict[str, Any]):
        self.calls.append(arguments)
        if arguments.get("coordinate"):
            x, y = arguments["coordinate"]
            self.resolver.cursor = (round(x * 1.256), round(y * 1.256))
        return [types.TextContent(type="text", text="ok")]


@pytest.mark.asyncio
async def test_computer_click_premoves_and_checks_real_cursor(tmp_path: Path) -> None:
    resolver = MockContextResolver()
    resolver.register_point(1256, 502, SEND_BTN)  # where the click really lands
    downstream = ScalingDownstream(resolver)
    proxy = PixelGuardMCPProxy(
        interceptor=_interceptor(resolver, AutoApprovalGate(approve=False), tmp_path),
        executor=downstream,
    )
    with pytest.raises(PolicyBlockedError):
        await proxy.handle_tool_call("computer", {"action": "left_click", "coordinate": [1000, 400]})
    # Only the harmless mouse_move ran; the click itself was blocked.
    assert [c["action"] for c in downstream.calls] == ["mouse_move"]


@pytest.mark.asyncio
async def test_calls_are_serialized_while_approval_pending(tmp_path: Path) -> None:
    import asyncio

    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_human(*_: Any) -> ApprovalDecision:
        started.set()
        await release.wait()
        return ApprovalDecision(approved=False, reason="denied")

    resolver = MockContextResolver(default_context=SEND_BTN)
    executor = RecordingExecutor()
    proxy = PixelGuardMCPProxy(
        interceptor=_interceptor(resolver, CallbackApprovalGate(slow_human), tmp_path),
        executor=executor,
    )
    send = asyncio.create_task(proxy.handle_tool_call("click", {"x": 1, "y": 1}))
    await started.wait()
    # Agent tries to press Enter on the open dialog in parallel.
    enter = asyncio.create_task(proxy.handle_tool_call("press_hotkey", {"keys": ["enter"]}))
    await asyncio.sleep(0.05)
    assert executor.executed == []  # Enter did not run while dialog was open
    release.set()
    with pytest.raises(PolicyBlockedError):
        await send
    await enter
    assert [n for n, _ in executor.executed] == ["press_hotkey"]
