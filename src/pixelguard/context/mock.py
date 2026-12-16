"""Deterministic MockContextResolver for unit tests, CI, and offline policy simulations."""

from __future__ import annotations

from dataclasses import dataclass

from pixelguard.context.base import ContextResolver
from pixelguard.models import ActionContext


@dataclass(frozen=True)
class MockRegion:
    """Axis-aligned screen rectangle mapped to a deterministic ActionContext."""

    x1: int
    y1: int
    x2: int
    y2: int
    context: ActionContext

    def contains(self, x: int, y: int) -> bool:
        return self.x1 <= x <= self.x2 and self.y1 <= y <= self.y2


class MockContextResolver(ContextResolver):
    """In-memory deterministic context resolver supporting exact points, regions, and focus."""

    def __init__(
        self,
        default_context: ActionContext | None = None,
        focused_context: ActionContext | None = None,
        point_map: dict[tuple[int, int], ActionContext] | None = None,
        regions: list[MockRegion] | None = None,
    ) -> None:
        self._default_context = default_context or ActionContext(
            app_name="Google Chrome",
            window_title="Example Page - Google Chrome",
            element_role="AXButton",
            element_label="Continue",
            url_domain="example.com",
            backend="mock",
        )
        self._focused_context = focused_context or self._default_context
        self._point_map: dict[tuple[int, int], ActionContext] = dict(point_map or {})
        self._regions: list[MockRegion] = list(regions or [])
        self.calls: list[tuple[int | None, int | None]] = []
        self.cursor: tuple[int, int] | None = None

    def cursor_position(self) -> tuple[int, int] | None:
        return self.cursor

    @property
    def backend_name(self) -> str:
        return "mock"

    def register_point(self, x: int, y: int, context: ActionContext) -> None:
        """Bind an exact (x, y) coordinate to a fixture context."""
        self._point_map[(x, y)] = context

    def register_region(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        context: ActionContext,
    ) -> None:
        """Bind a rectangular screen region to a fixture context."""
        self._regions.append(MockRegion(x1=x1, y1=y1, x2=x2, y2=y2, context=context))

    def set_focused(self, context: ActionContext) -> None:
        """Update the context returned when resolving the currently focused window."""
        self._focused_context = context

    def resolve_at(self, x: int, y: int) -> ActionContext:
        self.calls.append((x, y))

        if (x, y) in self._point_map:
            return self._clone_with_coords(self._point_map[(x, y)], x, y)

        for region in self._regions:
            if region.contains(x, y):
                return self._clone_with_coords(region.context, x, y)

        return self._clone_with_coords(self._default_context, x, y)

    def resolve_focused(self) -> ActionContext:
        self.calls.append((None, None))
        return self._focused_context.model_copy(update={"backend": self.backend_name})

    def _clone_with_coords(
        self,
        ctx: ActionContext,
        x: int,
        y: int,
    ) -> ActionContext:
        return ctx.model_copy(update={"x": x, "y": y, "backend": self.backend_name})
