"""Parsers for SPF, DKIM and DMARC evidence in mail headers."""

from __future__ import annotations

import re
from typing import Iterable

from .models import AuthSummary, DkimSignature

AUTH_RESULT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE
)
SPF_RESULT_RE = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)
SPF_STATUSES = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
}
METHODS = ("spf", "dkim", "dmarc")


def normalize_header(value: str) -> str:
    """Unfold a header value and collapse all whitespace runs."""
    return " ".join(str(value).split())


def parse_authentication_results(values: Iterable[str]) -> dict[str, list[str]]:
    """Return SPF, DKIM and DMARC results found in Authentication-Results headers."""
    results: dict[str, list[str]] = {method: [] for method in METHODS}
    for raw in values:
        for match in AUTH_RESULT_RE.finditer(normalize_header(raw)):
            method = match.group(1).lower()
            status = match.group(2).lower()
            results[method].append(status)
    return results


def parse_received_spf(values: Iterable[str]) -> list[str]:
    """Return the result word of each Received-SPF header."""
    results: list[str] = []
    for raw in values:
        match = SPF_RESULT_RE.match(normalize_header(raw))
        if not match:
            continue
        status = match.group(1).lower()
        if status in SPF_STATUSES:
            results.append(status)
    return results


def summarize_auth(
    auth_headers: Iterable[str],
    received_spf_headers: Iterable[str],
) -> AuthSummary:
    """Combine Authentication-Results and Received-SPF headers into one summary."""
    auth_headers = list(auth_headers)
    parsed = parse_authentication_results(auth_headers)
    received_spf = parse_received_spf(received_spf_headers)
    return AuthSummary(
        spf=tuple(parsed["spf"] + received_spf),
        dkim=tuple(parsed["dkim"]),
        dmarc=tuple(parsed["dmarc"]),
        header_count=len(auth_headers),
        received_spf=tuple(received_spf),
    )


def parse_dkim_signature(raw: str) -> DkimSignature:
    """Extract the d=, s= and a= tags from one DKIM-Signature header."""
    tags: dict[str, str] = {}
    for part in normalize_header(raw).split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        if key and key not in tags:
            tags[key] = value.strip().strip('"')
    return DkimSignature(
        domain=tags.get("d", "").lower().rstrip("."),
        selector=tags.get("s", ""),
        algorithm=tags.get("a", "").lower(),
    )
