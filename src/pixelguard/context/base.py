"""Abstract base interface and shared utilities for OS context resolvers."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from urllib.parse import urlparse

from pixelguard.models import ActionContext

# Matches explicit URLs or domain-like hostnames inside window titles / address bars.
_URL_SCHEME_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_DOMAIN_TOKEN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b",
    re.IGNORECASE,
)

# Common well-known browser window title hints when accessibility URL isn't exposed.
_KNOWN_TITLE_DOMAINS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgmail\b", re.IGNORECASE), "mail.google.com"),
    (re.compile(r"\bgoogle\s+mail\b", re.IGNORECASE), "mail.google.com"),
    (re.compile(r"\bstripe\s+(dashboard|checkout)\b", re.IGNORECASE), "stripe.com"),
    (re.compile(r"\bpaypal\b", re.IGNORECASE), "paypal.com"),
    (re.compile(r"\bgithub\b", re.IGNORECASE), "github.com"),
    (re.compile(r"\bproton\s*mail\b", re.IGNORECASE), "mail.proton.me"),
)

# File extensions that should not be confused with domain names in window titles.
_NON_DOMAIN_TLDS = frozenset(
    {
        "py",
        "ts",
        "tsx",
        "js",
        "jsx",
        "json",
        "yaml",
        "yml",
        "md",
        "txt",
        "pdf",
        "png",
        "jpg",
        "jpeg",
        "svg",
        "csv",
        "log",
        "sh",
        "toml",
        "lock",
        "rs",
        "go",
        "cpp",
        "hpp",
        "swift",
        "zip",
        "tar",
        "gz",
    }
)


def extract_domain(raw_value: str | None) -> str | None:
    """Extract a normalized lowercase hostname from a URL, address string, or window title."""
    if not raw_value:
        return None
    text = raw_value.strip()
    if not text:
        return None

    # 1. Explicit http(s) URL anywhere in string.
    url_match = _URL_SCHEME_RE.search(text)
    if url_match:
        parsed = urlparse(url_match.group(0))
        if parsed.hostname:
            return parsed.hostname.lower().rstrip(".")

    # 2. Direct schemeless URL (e.g. "mail.google.com/mail/u/0" or "checkout.stripe.com:443/pay").
    if " " not in text and "." in text and not text.startswith("/"):
        candidate = text if "://" in text else f"https://{text}"
        parsed = urlparse(candidate)
        if parsed.hostname and "." in parsed.hostname:
            host = parsed.hostname.lower().rstrip(".")
            tld = host.rsplit(".", 1)[-1]
            if tld not in _NON_DOMAIN_TLDS and tld.isalpha() and len(tld) >= 2:
                return host

    # 3. Domain token embedded in a window title (e.g. "Checkout - checkout.stripe.com - Chrome").
    for match in _DOMAIN_TOKEN_RE.finditer(text):
        host = match.group(1).lower().rstrip(".")
        tld = host.rsplit(".", 1)[-1]
        if tld not in _NON_DOMAIN_TLDS and tld.isalpha() and len(tld) >= 2:
            return host

    # 4. Best-effort fallback for well-known web app titles.
    for pattern, domain in _KNOWN_TITLE_DOMAINS:
        if pattern.search(text):
            return domain

    return None


class ContextResolver(ABC):
    """Platform-independent interface for resolving OS UI context."""

    @property
    @abstractmethod
    def backend_name(self) -> str:
        """Short identifier for this resolver backend (e.g., 'macos', 'mock')."""

    def resolve(self, x: int | None = None, y: int | None = None) -> ActionContext:
        """Resolve UI context at screen coordinates (x, y) or for the focused window."""
        if x is not None and y is not None:
            return self.resolve_at(x, y)
        return self.resolve_focused()

    @abstractmethod
    def resolve_at(self, x: int, y: int) -> ActionContext:
        """Resolve the application, window, and UI element under screen point (x, y)."""

    @abstractmethod
    def resolve_focused(self) -> ActionContext:
        """Resolve the currently active application, window, and focused UI element."""

    def cursor_position(self) -> tuple[int, int] | None:
        """Current mouse cursor in top-left-origin screen points, or None if unknown."""
        return None
