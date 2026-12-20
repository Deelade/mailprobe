"""Shared helpers for the mailprobe test suite."""

from mailprobe.engine import analyze_bytes
from mailprobe.parser import parse_email


def build(*headers: str, body: str = "") -> bytes:
    """Build a raw RFC 5322 message from header lines and a body."""
    text = "\r\n".join(headers) + "\r\n\r\n" + body
    return text.encode("utf-8")


def parse_headers(*headers: str, body: str = ""):
    """Parse a message built from header lines."""
    return parse_email(build(*headers, body=body))


def analyze_headers(*headers: str, body: str = ""):
    """Analyze a message built from header lines."""
    return analyze_bytes(build(*headers, body=body), "test.eml")


def rule_ids(result) -> list[str]:
    """Return finding rule IDs in report order."""
    return [finding.rule_id for finding in result.findings]


def finding_map(result) -> dict:
    """Return findings keyed by rule ID."""
    return {finding.rule_id: finding for finding in result.findings}
