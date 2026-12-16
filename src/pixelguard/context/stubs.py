"""Extensible stubs for future Windows (UI Automation) and Linux (AT-SPI) resolvers."""

from __future__ import annotations

from pixelguard.context.base import ContextResolver
from pixelguard.models import ActionContext


class FallbackContextResolver(ContextResolver):
    """Graceful fallback resolver used when no native OS accessibility backend is active."""

    def __init__(self, reason: str = "no_native_backend") -> None:
        self._reason = reason

    @property
    def backend_name(self) -> str:
        return "fallback"

    def resolve_at(self, x: int, y: int) -> ActionContext:
        return ActionContext(
            x=x,
            y=y,
            backend=self.backend_name,
            metadata={"fallback_reason": self._reason},
        )

    def resolve_focused(self) -> ActionContext:
        return ActionContext(
            backend=self.backend_name,
            metadata={"fallback_reason": self._reason},
        )


class WindowsUIAContextResolver(ContextResolver):
    """Placeholder for future Windows UI Automation (uiautomation / comtypes) backend."""

    @property
    def backend_name(self) -> str:
        return "windows_uia"

    def resolve_at(self, x: int, y: int) -> ActionContext:
        raise NotImplementedError(
            "Windows UI Automation backend is planned for v2. "
            "Contribute a comtypes/UIAutomationClient implementation here."
        )

    def resolve_focused(self) -> ActionContext:
        raise NotImplementedError(
            "Windows UI Automation backend is planned for v2."
        )


class LinuxATSPIContextResolver(ContextResolver):
    """Placeholder for future Linux AT-SPI2 (pyatspi) backend."""

    @property
    def backend_name(self) -> str:
        return "linux_atspi"

    def resolve_at(self, x: int, y: int) -> ActionContext:
        raise NotImplementedError(
            "Linux AT-SPI2 backend is planned for v2. "
            "Contribute a pyatspi / gi.repository.Atspi implementation here."
        )

    def resolve_focused(self) -> ActionContext:
        raise NotImplementedError(
            "Linux AT-SPI2 backend is planned for v2."
        )
