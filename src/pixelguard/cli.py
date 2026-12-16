"""Command-line interface for PixelGuard."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from pixelguard import __version__
from pixelguard.audit import DEFAULT_AUDIT_LOG_PATH, AuditLogger
from pixelguard.context import create_context_resolver
from pixelguard.gate import create_approval_gate
from pixelguard.models import ActionRequest, ActionType
from pixelguard.policy import PolicyEngine
from pixelguard.proxy import (
    DryRunExecutor,
    LocalOSExecutor,
    PixelGuardInterceptor,
    PixelGuardMCPProxy,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pixelguard",
        description="Deterministic OS-level firewall and MCP proxy for computer-use agents.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pixelguard {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # ------------------------------------------------------------------
    # pixelguard run
    # ------------------------------------------------------------------
    run_parser = subparsers.add_parser(
        "run",
        help="Start the PixelGuard MCP stdio proxy server.",
    )
    run_parser.add_argument(
        "--policy",
        type=Path,
        default=Path("policy.yaml"),
        help="Path to policy.yaml (default: ./policy.yaml).",
    )
    run_parser.add_argument(
        "--downstream",
        type=str,
        default=None,
        help=(
            "Optional downstream computer-use MCP server command to proxy "
            "(e.g. 'npx -y @opensky/computer-use-mcp')."
        ),
    )
    run_parser.add_argument(
        "--audit-log",
        type=Path,
        default=DEFAULT_AUDIT_LOG_PATH,
        help=f"Path to JSONL audit log (default: {DEFAULT_AUDIT_LOG_PATH}).",
    )
    run_parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Override approval dialog timeout in seconds (defaults to policy.yaml value).",
    )
    run_parser.add_argument(
        "--context",
        choices=["auto", "macos", "mock", "fallback"],
        default="auto",
        help="OS context resolver backend (default: auto).",
    )
    run_parser.add_argument(
        "--gate",
        choices=["auto", "macos", "tkinter", "deny", "approve"],
        default="auto",
        help="Human-in-the-Loop approval dialog backend (default: auto).",
    )
    run_parser.add_argument(
        "--execute-local",
        action="store_true",
        help="Enable local command execution when running without --downstream (default: dry-run).",
    )

    # ------------------------------------------------------------------
    # pixelguard test-context
    # ------------------------------------------------------------------
    ctx_parser = subparsers.add_parser(
        "test-context",
        help="Inspect resolved OS UI context at (x, y) or focused window, optionally testing policy.",
    )
    ctx_parser.add_argument("--x", type=int, default=None, help="Screen X coordinate.")
    ctx_parser.add_argument("--y", type=int, default=None, help="Screen Y coordinate.")
    ctx_parser.add_argument(
        "--context",
        choices=["auto", "macos", "mock", "fallback"],
        default="auto",
        help="OS context resolver backend (default: auto).",
    )
    ctx_parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Optional policy.yaml path to evaluate the resolved context against.",
    )
    ctx_parser.add_argument(
        "--action",
        choices=[a.value for a in ActionType if a != ActionType.CUSTOM],
        default=ActionType.CLICK.value,
        help="Simulated action type when --policy is supplied (default: click).",
    )
    ctx_parser.add_argument(
        "--text",
        type=str,
        default=None,
        help="Simulated text or command payload when --policy is supplied.",
    )
    ctx_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output structured JSON.",
    )

    # ------------------------------------------------------------------
    # pixelguard validate-policy
    # ------------------------------------------------------------------
    val_parser = subparsers.add_parser(
        "validate-policy",
        help="Validate a policy.yaml file and display loaded rules.",
    )
    val_parser.add_argument(
        "--policy",
        type=Path,
        default=Path("policy.yaml"),
        help="Path to policy.yaml (default: ./policy.yaml).",
    )

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    engine = PolicyEngine.from_yaml(args.policy)
    resolver = create_context_resolver(args.context)
    gate = create_approval_gate(args.gate)
    audit = AuditLogger(args.audit_log)

    interceptor = PixelGuardInterceptor(
        policy_engine=engine,
        context_resolver=resolver,
        approval_gate=gate,
        audit_logger=audit,
        approval_timeout_seconds=args.timeout,
    )
    executor = LocalOSExecutor() if args.execute_local else DryRunExecutor()
    proxy = PixelGuardMCPProxy(
        interceptor=interceptor,
        executor=executor,
        downstream_command=args.downstream,
    )

    try:
        asyncio.run(proxy.run_stdio())
    except KeyboardInterrupt:
        return 0
    return 0


def _cmd_test_context(args: argparse.Namespace) -> int:
    if (args.x is None) != (args.y is None):
        print("Error: --x and --y must either both be provided or both be omitted.", file=sys.stderr)
        return 2

    resolver = create_context_resolver(args.context)
    context = resolver.resolve(args.x, args.y)

    evaluation = None
    if args.policy is not None:
        engine = PolicyEngine.from_yaml(args.policy)
        action_type = ActionType(args.action)
        action_req = ActionRequest(
            action=action_type,
            tool_name=action_type.value,
            x=args.x,
            y=args.y,
            text=args.text if action_type == ActionType.TYPE_TEXT else None,
            command=args.text if action_type == ActionType.RUN_COMMAND else None,
        )
        evaluation = engine.evaluate(action_req, context)

    if args.as_json:
        output: dict[str, object] = {"context": context.model_dump()}
        if evaluation is not None:
            output["evaluation"] = evaluation.model_dump()
        print(json.dumps(output, indent=2))
        return 0

    target = f"({args.x}, {args.y})" if args.x is not None else "focused window"
    print(f"PixelGuard Context Probe @ {target} [backend={context.backend}]")
    print(f"  App:           {context.app_name or '<unknown>'}")
    print(f"  Window Title:  {context.window_title or '<unknown>'}")
    print(f"  Element Role:  {context.element_role or '<unknown>'}")
    print(f"  Element Label: {context.element_label or '<unlabeled>'}")
    print(f"  URL Domain:    {context.url_domain or '<none>'}")
    if context.metadata:
        print(f"  Metadata:      {json.dumps(context.metadata)}")

    if evaluation is not None:
        print("\nPolicy Evaluation:")
        print(f"  Verdict:       {evaluation.verdict.value}")
        print(f"  Matched Rule:  {evaluation.matched_rule or '<default_action>'}")
        print(f"  Reason:        {evaluation.reason}")
        print(f"  Latency:       {evaluation.latency_ms:.4f} ms")

    return 0


def _cmd_validate_policy(args: argparse.Namespace) -> int:
    engine = PolicyEngine.from_yaml(args.policy)
    cfg = engine.config
    print(
        f"Valid policy: {args.policy} "
        f"(version={cfg.version}, rules={engine.rule_count}, "
        f"default_action={cfg.default_action.value}, "
        f"timeout={cfg.approval_timeout_seconds}s)"
    )
    for idx, rule in enumerate(cfg.rules, start=1):
        status = "ON" if rule.enabled else "OFF"
        print(f"  {idx:02d}. [{rule.verdict.value:<16}] ({status}) {rule.name}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "test-context":
            return _cmd_test_context(args)
        if args.command == "validate-policy":
            return _cmd_validate_policy(args)
    except Exception as exc:  # noqa: BLE001
        print(f"pixelguard error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
