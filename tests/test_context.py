"""Unit tests for ContextResolver abstractions, MockContextResolver, and domain extraction."""

from __future__ import annotations

import pytest

from pixelguard.context import (
    ActionContext,
    FallbackContextResolver,
    MockContextResolver,
    create_context_resolver,
    extract_domain,
)


def test_mock_resolver_point_region_and_fallback_priority() -> None:
    default_ctx = ActionContext(
        app_name="Finder",
        window_title="Desktop",
        element_role="AXGroup",
        element_label="Desktop",
    )
    region_ctx = ActionContext(
        app_name="Google Chrome",
        window_title="Stripe Checkout",
        element_role="AXWebArea",
        element_label="Checkout Form",
        url_domain="checkout.stripe.com",
    )
    button_ctx = ActionContext(
        app_name="Google Chrome",
        window_title="Stripe Checkout",
        element_role="AXButton",
        element_label="Pay $99.00",
        url_domain="checkout.stripe.com",
    )

    resolver = MockContextResolver(default_context=default_ctx)
    resolver.register_region(100, 100, 800, 600, region_ctx)
    resolver.register_point(500, 300, button_ctx)

    # Exact point takes precedence over enclosing region.
    hit_button = resolver.resolve(500, 300)
    assert hit_button.element_label == "Pay $99.00"
    assert hit_button.x == 500
    assert hit_button.y == 300
    assert hit_button.backend == "mock"

    # Coordinate inside region returns region context with actual coordinates.
    hit_region = resolver.resolve(250, 250)
    assert hit_region.url_domain == "checkout.stripe.com"
    assert hit_region.element_role == "AXWebArea"
    assert (hit_region.x, hit_region.y) == (250, 250)

    # Coordinate outside all regions returns default context.
    hit_default = resolver.resolve(10, 10)
    assert hit_default.app_name == "Finder"
    assert (hit_default.x, hit_default.y) == (10, 10)

    assert resolver.calls == [(500, 300), (250, 250), (10, 10)]


def test_mock_resolver_focused_window() -> None:
    focused = ActionContext(
        app_name="Terminal",
        window_title="nayan — zsh",
        element_role="AXTextArea",
        element_label="Shell",
    )
    resolver = MockContextResolver(focused_context=focused)
    ctx = resolver.resolve()
    assert ctx.app_name == "Terminal"
    assert ctx.x is None
    assert ctx.y is None
    assert resolver.calls == [(None, None)]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://checkout.stripe.com/c/pay/cs_test_123", "checkout.stripe.com"),
        ("http://MAIL.GOOGLE.COM/mail/u/0/#inbox", "mail.google.com"),
        ("mail.google.com/mail/u/0", "mail.google.com"),
        ("Checkout — checkout.stripe.com — Google Chrome", "checkout.stripe.com"),
        ("Inbox (3) - user@example.org - Gmail", "example.org"),
        ("Compose - Gmail - Google Chrome", "mail.google.com"),
        ("policy.yaml — Visual Studio Code", None),
        ("main.py — Terminal", None),
        ("", None),
        (None, None),
    ],
)
def test_extract_domain(raw: str | None, expected: str | None) -> None:
    assert extract_domain(raw) == expected


def test_create_context_resolver_factory() -> None:
    assert isinstance(create_context_resolver("mock"), MockContextResolver)
    assert isinstance(create_context_resolver("fallback"), FallbackContextResolver)
    with pytest.raises(ValueError, match="Unknown context backend"):
        create_context_resolver("invalid-backend")
