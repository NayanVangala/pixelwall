"""OS Context Resolver package."""

from __future__ import annotations

import sys

from pixelguard.context.base import ContextResolver, extract_domain
from pixelguard.context.macos import MacOSContextResolver
from pixelguard.context.mock import MockContextResolver, MockRegion
from pixelguard.context.stubs import (
    FallbackContextResolver,
    LinuxATSPIContextResolver,
    WindowsUIAContextResolver,
)
from pixelguard.models import ActionContext


def create_context_resolver(backend: str = "auto") -> ContextResolver:
    """Instantiate the appropriate ContextResolver for the current platform or requested mode."""
    normalized = backend.strip().lower()
    if normalized == "mock":
        return MockContextResolver()
    if normalized == "fallback":
        return FallbackContextResolver(reason="explicit_fallback")
    if normalized == "macos":
        return MacOSContextResolver()
    if normalized == "windows":
        return WindowsUIAContextResolver()
    if normalized == "linux":
        return LinuxATSPIContextResolver()
    if normalized != "auto":
        raise ValueError(
            f"Unknown context backend '{backend}'. Expected one of: auto, macos, mock, fallback."
        )

    if sys.platform == "darwin":
        try:
            return MacOSContextResolver()
        except RuntimeError as exc:
            return FallbackContextResolver(reason=str(exc))

    return FallbackContextResolver(reason=f"unsupported_platform:{sys.platform}")


__all__ = [
    "ActionContext",
    "ContextResolver",
    "FallbackContextResolver",
    "LinuxATSPIContextResolver",
    "MacOSContextResolver",
    "MockContextResolver",
    "MockRegion",
    "WindowsUIAContextResolver",
    "create_context_resolver",
    "extract_domain",
]
