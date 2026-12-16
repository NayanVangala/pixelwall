"""Hotkey rules: keyboard shortcuts must not bypass the click-based send/pay/delete rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from pixelguard.models import ActionContext, ActionType, Verdict
from pixelguard.policy import PolicyEngine, _normalize_hotkey
from pixelguard.proxy import normalize_action_request

POLICY = Path(__file__).resolve().parent.parent / "policy.yaml"


@pytest.fixture(scope="module")
def engine() -> PolicyEngine:
    return PolicyEngine.from_yaml(POLICY)


@pytest.mark.parametrize(
    ("combo", "expected"),
    [
        ("cmd+enter", "cmd+enter"),
        ("Return+Command", "cmd+enter"),
        ("super+Return", "cmd+enter"),
        ("shift+option+cmd+Delete", "cmd+alt+shift+backspace"),
        ("ctrl+c", "ctrl+c"),
        ("cmd+cmd+q", "cmd+q"),
    ],
)
def test_normalize_hotkey_aliases_and_order(combo: str, expected: str) -> None:
    assert _normalize_hotkey(combo) == expected


def _eval(engine: PolicyEngine, tool: str, args: dict, ctx: ActionContext):
    return engine.evaluate(normalize_action_request(tool, args), ctx)


GMAIL = ActionContext(app_name="Google Chrome", url_domain="mail.google.com", backend="mock")


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("press_hotkey", {"keys": ["cmd", "enter"]}),
        ("press_hotkey", {"keys": ["Command", "Return"]}),
        ("hotkey", {"hotkey": "ctrl+Return"}),
        ("key", {"key": "super+Return"}),
        # Anthropic computer tool shape.
        ("computer", {"action": "key", "text": "cmd+Return"}),
    ],
)
def test_webmail_send_hotkey_requires_approval(engine, tool, args) -> None:
    res = _eval(engine, tool, args, GMAIL)
    assert res.verdict == Verdict.REQUIRE_APPROVAL
    assert res.matched_rule == "approve_webmail_send_hotkey"


def test_anthropic_key_action_populates_keys() -> None:
    req = normalize_action_request("computer", {"action": "key", "text": "cmd+Return"})
    assert req.action == ActionType.PRESS_HOTKEY
    assert req.keys == ["cmd", "Return"]


def test_mail_app_send_shortcut(engine) -> None:
    ctx = ActionContext(app_name="Mail", backend="mock")
    res = _eval(engine, "press_hotkey", {"keys": ["cmd", "shift", "d"]}, ctx)
    assert res.matched_rule == "approve_desktop_mail_send_hotkey"


def test_payment_enter_and_finder_delete_and_terminal_paste(engine) -> None:
    stripe = ActionContext(app_name="Safari", url_domain="checkout.stripe.com", backend="mock")
    assert _eval(engine, "key", {"key": "Return"}, stripe).matched_rule == (
        "approve_payment_domain_enter"
    )
    finder = ActionContext(app_name="Finder", backend="mock")
    assert _eval(engine, "press_hotkey", {"keys": ["cmd", "delete"]}, finder).matched_rule == (
        "approve_finder_delete_hotkeys"
    )
    iterm = ActionContext(app_name="iTerm2", backend="mock")
    assert _eval(engine, "press_hotkey", {"keys": ["cmd", "v"]}, iterm).matched_rule == (
        "approve_paste_into_terminal"
    )


def test_harmless_hotkeys_still_allowed(engine) -> None:
    # Enter in Gmail body is a newline; cmd+c in Terminal is copy; cmd+v in Notes is fine.
    assert _eval(engine, "key", {"key": "Return"}, GMAIL).verdict == Verdict.ALLOW
    term = ActionContext(app_name="Terminal", backend="mock")
    assert _eval(engine, "press_hotkey", {"keys": ["cmd", "c"]}, term).verdict == Verdict.ALLOW
    notes = ActionContext(app_name="Notes", backend="mock")
    assert _eval(engine, "press_hotkey", {"keys": ["cmd", "v"]}, notes).verdict == Verdict.ALLOW
