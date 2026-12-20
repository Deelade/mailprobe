"""Small HTML scanner: forms and links whose text claims another domain."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from .models import AnchorMismatch, FormInfo
from .urls import host_of, registrable_domain

DOMAIN_TEXT_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})\b", re.IGNORECASE)
LINK_SCHEMES = ("http://", "https://", "//")


class _Scanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self.forms: list[FormInfo] = []
        self._anchor_href: str | None = None
        self._anchor_text: list[str] = []
        self._form_action: str | None = None
        self._form_password = False
        self._form_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag == "a":
            if self._anchor_href is not None:
                self._finish_anchor()
            self._anchor_href = values.get("href", "")
            self._anchor_text = []
        elif tag == "form":
            if self._form_depth:
                self._finish_form()
            self._form_action = values.get("action", "")
            self._form_password = False
            self._form_depth = 1
        elif tag == "input" and self._form_depth:
            if values.get("type", "").lower() == "password":
                self._form_password = True

    def handle_data(self, data: str) -> None:
        if self._anchor_href is not None:
            self._anchor_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "a" and self._anchor_href is not None:
            self._finish_anchor()
        elif tag == "form" and self._form_depth:
            self._finish_form()

    def close(self) -> None:
        super().close()
        if self._anchor_href is not None:
            self._finish_anchor()
        if self._form_depth:
            self._finish_form()

    def _finish_anchor(self) -> None:
        href = (self._anchor_href or "").strip()
        text = " ".join("".join(self._anchor_text).split())
        self.anchors.append((href, text))
        self._anchor_href = None
        self._anchor_text = []

    def _finish_form(self) -> None:
        action = (self._form_action or "").strip()
        self.forms.append(
            FormInfo(
                action=action,
                host=host_of(action),
                has_password_input=self._form_password,
            )
        )
        self._form_action = None
        self._form_password = False
        self._form_depth = 0


def claimed_host(text: str) -> str:
    """Return the first host or URL shown in link text, if any."""
    for raw in text.split():
        token = raw.strip("()[]<>\"'")
        lowered = token.lower()
        if lowered.startswith(LINK_SCHEMES) or lowered.startswith("www."):
            host = host_of(token)
            if host:
                return host
    match = DOMAIN_TEXT_RE.search(text)
    if match:
        return match.group(1).lower()
    return ""


def _is_http_link(href: str) -> bool:
    lowered = href.lower()
    return lowered.startswith(("http://", "https://", "//", "www."))


def is_anchor_mismatch(href: str, text: str) -> tuple[str, str] | None:
    """Return (host, claimed_host) when link text claims a different domain."""
    if not href or not _is_http_link(href):
        return None
    host = host_of(href)
    claimed = claimed_host(text)
    if not host or not claimed:
        return None
    if registrable_domain(host) == registrable_domain(claimed):
        return None
    return host, claimed


def scan_html(markup: str) -> tuple[list[FormInfo], list[AnchorMismatch]]:
    """Return forms and deceptive anchors found in an HTML body."""
    scanner = _Scanner()
    try:
        scanner.feed(markup or "")
        scanner.close()
    except Exception:  # pragma: no cover - HTMLParser is very tolerant
        pass
    mismatches: list[AnchorMismatch] = []
    seen: set[tuple[str, str]] = set()
    for href, text in scanner.anchors:
        result = is_anchor_mismatch(href, text)
        if result is None:
            continue
        host, claimed = result
        key = (href, claimed)
        if key in seen:
            continue
        seen.add(key)
        mismatches.append(
            AnchorMismatch(href=href, host=host, text=text, claimed_host=claimed)
        )
    return scanner.forms, mismatches
