"""Unit tests for the PixelGuard CLI."""

from __future__ import annotations

import json
from pathlib import Path

from pixelguard.cli import main

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


def test_cli_validate_policy(capsys) -> None:
    code = main(["validate-policy", "--policy", str(DEFAULT_POLICY_PATH)])
    assert code == 0
    captured = capsys.readouterr()
    assert "Valid policy:" in captured.out
    assert "block_destructive_shell_commands" in captured.out


def test_cli_test_context_mock_json(capsys) -> None:
    code = main(
        [
            "test-context",
            "--x",
            "500",
            "--y",
            "300",
            "--context",
            "mock",
            "--policy",
            str(DEFAULT_POLICY_PATH),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["context"]["backend"] == "mock"
    assert payload["context"]["x"] == 500
    assert payload["context"]["y"] == 300
    assert payload["evaluation"]["verdict"] == "ALLOW"


def test_cli_test_context_rejects_partial_coordinates(capsys) -> None:
    code = main(["test-context", "--x", "500", "--context", "mock"])
    assert code == 2
    assert "--x and --y" in capsys.readouterr().err
