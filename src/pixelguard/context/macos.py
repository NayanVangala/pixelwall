"""macOS Accessibility (AXUIElement) + NSWorkspace context resolver."""

from __future__ import annotations

import sys
from collections import deque
from typing import Any

from pixelguard.context.base import ContextResolver, extract_domain
from pixelguard.models import ActionContext

_BROWSER_APP_NAMES = frozenset(
    {
        "google chrome",
        "google chrome canary",
        "chromium",
        "safari",
        "safari technology preview",
        "arc",
        "brave browser",
        "microsoft edge",
        "firefox",
        "opera",
        "vivaldi",
        "orion",
    }
)

_MAX_PARENT_DEPTH = 24
_MAX_URL_SCAN_NODES = 48


def _load_macos_frameworks() -> tuple[Any, Any]:
    """Lazily import pyobjc frameworks so non-macOS environments remain import-safe."""
    if sys.platform != "darwin":
        raise RuntimeError(
            "MacOSContextResolver requires macOS (darwin). "
            "Use MockContextResolver or FallbackContextResolver on other platforms."
        )
    try:
        import ApplicationServices  # type: ignore[import-not-found]
        from AppKit import NSRunningApplication, NSWorkspace  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "pyobjc frameworks are required on macOS. Install with: "
            "pip install pyobjc-framework-ApplicationServices pyobjc-framework-Cocoa"
        ) from exc
    return ApplicationServices, (NSWorkspace, NSRunningApplication)


class MacOSContextResolver(ContextResolver):
    """Low-latency macOS context resolver backed by AXUIElement and NSWorkspace."""

    def __init__(self) -> None:
        self._ax, (self._ns_workspace, self._ns_running_app) = _load_macos_frameworks()

    @property
    def backend_name(self) -> str:
        return "macos"

    def is_accessibility_trusted(self) -> bool:
        """Return True if the current process holds macOS Accessibility permission."""
        try:
            return bool(self._ax.AXIsProcessTrusted())
        except Exception:  # noqa: BLE001
            return False

    def cursor_position(self) -> tuple[int, int] | None:
        """Mouse location flipped from Cocoa bottom-left origin to top-left screen points."""
        try:
            from AppKit import NSEvent, NSScreen  # type: ignore[import-not-found]

            loc = NSEvent.mouseLocation()
            primary_h = NSScreen.screens()[0].frame().size.height
            return round(loc.x), round(primary_h - loc.y)
        except Exception:  # noqa: BLE001
            return None

    def resolve_at(self, x: int, y: int) -> ActionContext:
        """Query AXUIElementCopyElementAtPosition(x, y) and enrich with app/window/domain."""
        trusted = self.is_accessibility_trusted()
        system_wide = self._ax.AXUIElementCreateSystemWide()
        err, element = self._ax.AXUIElementCopyElementAtPosition(
            system_wide, float(x), float(y), None
        )
        if err != 0 or element is None:
            ctx = self.resolve_focused()
            ctx.x = x
            ctx.y = y
            ctx.metadata["accessibility_trusted"] = trusted
            ctx.metadata["hit_test_error"] = int(err)
            return ctx

        return self._build_context_from_element(element, x=x, y=y, trusted=trusted)

    def resolve_focused(self) -> ActionContext:
        """Query NSWorkspace frontmost app and AXFocusedUIElement / AXFocusedWindow."""
        trusted = self.is_accessibility_trusted()
        app_name, pid = self._get_frontmost_app()
        if pid is None:
            return ActionContext(
                app_name=app_name,
                backend=self.backend_name,
                metadata={"accessibility_trusted": trusted},
            )

        app_element = self._ax.AXUIElementCreateApplication(pid)
        focused_el = self._copy_attr(app_element, "AXFocusedUIElement")
        focused_window = self._copy_attr(app_element, "AXFocusedWindow")

        if focused_el is not None:
            ctx = self._build_context_from_element(
                focused_el,
                x=None,
                y=None,
                trusted=trusted,
                fallback_app_name=app_name,
                fallback_window=focused_window,
            )
            return ctx

        window_title = self._as_str(self._copy_attr(focused_window, "AXTitle"))
        url_domain = self._extract_browser_domain(app_name, focused_window, window_title)
        return ActionContext(
            app_name=app_name,
            window_title=window_title,
            element_role="",
            element_label="",
            url_domain=url_domain,
            backend=self.backend_name,
            metadata={"accessibility_trusted": trusted},
        )

    def _build_context_from_element(
        self,
        element: Any,
        *,
        x: int | None,
        y: int | None,
        trusted: bool,
        fallback_app_name: str = "",
        fallback_window: Any = None,
    ) -> ActionContext:
        app_name = self._app_name_for_element(element) or fallback_app_name
        role = self._as_str(self._copy_attr(element, "AXRole"))
        label = self._extract_element_label(element)

        window_el = self._find_ancestor_window(element) or fallback_window
        window_title = self._as_str(self._copy_attr(window_el, "AXTitle")) if window_el else ""

        url_domain = self._extract_browser_domain(
            app_name,
            window_el,
            window_title,
            element=element,
        )

        metadata: dict[str, Any] = {"accessibility_trusted": trusted}
        subrole = self._as_str(self._copy_attr(element, "AXSubrole"))
        if subrole:
            metadata["element_subrole"] = subrole

        return ActionContext(
            app_name=app_name,
            window_title=window_title,
            element_role=role,
            element_label=label,
            url_domain=url_domain,
            x=x,
            y=y,
            backend=self.backend_name,
            metadata=metadata,
        )

    def _get_frontmost_app(self) -> tuple[str, int | None]:
        try:
            front = self._ns_workspace.sharedWorkspace().frontmostApplication()
            if front is None:
                return "", None
            return str(front.localizedName() or ""), int(front.processIdentifier())
        except Exception:  # noqa: BLE001
            return "", None

    def _app_name_for_element(self, element: Any) -> str:
        try:
            err, pid = self._ax.AXUIElementGetPid(element, None)
            if err == 0 and pid:
                app = self._ns_running_app.runningApplicationWithProcessIdentifier_(pid)
                if app is not None and app.localizedName():
                    return str(app.localizedName())
        except Exception:  # noqa: BLE001, S110
            pass
        app_name, _ = self._get_frontmost_app()
        return app_name

    def _copy_attr(self, element: Any, attribute: str) -> Any:
        if element is None:
            return None
        try:
            err, value = self._ax.AXUIElementCopyAttributeValue(element, attribute, None)
            if err == 0:
                return value
        except Exception:  # noqa: BLE001
            return None
        return None

    def _extract_element_label(self, element: Any) -> str:
        """Extract the most descriptive visible label for an AXUIElement."""
        for attr in ("AXTitle", "AXDescription", "AXHelp", "AXPlaceholderValue", "AXValue"):
            val = self._as_str(self._copy_attr(element, attr))
            if val:
                return val

        # Some web buttons store their text inside a child AXStaticText element.
        children = self._copy_attr(element, "AXChildren")
        if children:
            for child in list(children)[:5]:
                child_role = self._as_str(self._copy_attr(child, "AXRole"))
                if child_role == "AXStaticText":
                    text = self._as_str(
                        self._copy_attr(child, "AXValue") or self._copy_attr(child, "AXTitle")
                    )
                    if text:
                        return text
        return ""

    def _find_ancestor_window(self, element: Any) -> Any:
        """Walk up AXParent links until reaching AXWindow (bounded to stay <5ms)."""
        direct_win = self._copy_attr(element, "AXWindow")
        if direct_win is not None:
            return direct_win

        current = element
        for _ in range(_MAX_PARENT_DEPTH):
            role = self._as_str(self._copy_attr(current, "AXRole"))
            if role == "AXWindow":
                return current
            parent = self._copy_attr(current, "AXParent")
            if parent is None:
                break
            current = parent
        return None

    def _extract_browser_domain(
        self,
        app_name: str,
        window_el: Any,
        window_title: str,
        *,
        element: Any = None,
    ) -> str | None:
        """Best-effort URL domain extraction from AXDocument, AXURL, address bar, or title."""
        is_browser = app_name.lower() in _BROWSER_APP_NAMES

        # 1. Fast O(1) check on element/window AXDocument or AXURL attributes.
        for candidate_el in (element, window_el):
            if candidate_el is None:
                continue
            for attr in ("AXDocument", "AXURL"):
                raw = self._copy_attr(candidate_el, attr)
                if raw is not None:
                    domain = extract_domain(str(raw))
                    if domain:
                        return domain

        # 2. Bounded BFS over browser toolbar / address bar (capped at _MAX_URL_SCAN_NODES).
        if is_browser and window_el is not None:
            domain = self._scan_window_for_url(window_el)
            if domain:
                return domain

        # 3. Fallback: inspect window title if it's a browser.
        if is_browser:
            return extract_domain(window_title)
        return None

    def _scan_window_for_url(self, window_el: Any) -> str | None:
        queue: deque[Any] = deque([window_el])
        visited = 0
        while queue and visited < _MAX_URL_SCAN_NODES:
            node = queue.popleft()
            visited += 1
            role = self._as_str(self._copy_attr(node, "AXRole"))

            if role == "AXWebArea":
                raw_url = self._copy_attr(node, "AXURL")
                if raw_url:
                    domain = extract_domain(str(raw_url))
                    if domain:
                        return domain

            if role in ("AXTextField", "AXComboBox"):
                desc = (
                    self._as_str(self._copy_attr(node, "AXDescription"))
                    + " "
                    + self._as_str(self._copy_attr(node, "AXTitle"))
                    + " "
                    + self._as_str(self._copy_attr(node, "AXIdentifier"))
                ).lower()
                if any(
                    token in desc
                    for token in ("address", "url", "location", "search", "omnibox")
                ):
                    val = self._as_str(self._copy_attr(node, "AXValue"))
                    domain = extract_domain(val)
                    if domain:
                        return domain

            # Only descend into structural containers to keep traversal fast.
            if role in ("AXWindow", "AXGroup", "AXToolbar", "AXSplitGroup", "AXTabGroup", "AXScrollArea"):
                children = self._copy_attr(node, "AXChildren")
                if children:
                    for child in list(children)[:12]:
                        queue.append(child)
        return None

    @staticmethod
    def _as_str(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value.strip()
        return str(value).strip()
