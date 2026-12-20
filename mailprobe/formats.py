"""Text and JSON report renderers."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import Address, AnalysisResult
from .rules import RULES
from .urls import defang_url

FORMATS = ("text", "json")


def _auth_label(results: tuple[str, ...]) -> str:
    return ",".join(results) if results else "none"


def _address_label(address: Address) -> str:
    if address.display:
        return f"{address.display} <{address.address}>"
    return address.address


def _header_lines(result: AnalysisResult) -> list[str]:
    parsed = result.parsed
    lines = [f"mailprobe {__version__}: {result.file}"]
    if parsed.from_addresses:
        lines.append("From: " + ", ".join(_address_label(a) for a in parsed.from_addresses))
    else:
        lines.append("From: (none)")
    lines.append(f"Subject: {parsed.subject or '(none)'}")
    lines.append(f"Risk: {result.risk_score()}/100 ({result.risk_level()})")
    auth = parsed.auth
    lines.append(
        "Authentication: spf={} dkim={} dmarc={}".format(
            _auth_label(auth.spf), _auth_label(auth.dkim), _auth_label(auth.dmarc)
        )
    )
    received = parsed.received_summary()
    lines.append(
        "Received hops: {hops} (internal {internal}, external {external}, "
        "unknown {unknown}, suspicious {suspicious})".format(**received)
    )
    lines.append(
        f"URLs: {len(parsed.urls)}, attachments: {len(parsed.attachments)}, "
        f"forms: {len(parsed.forms)}"
    )
    summary = result.summary()
    lines.append(
        "Findings: {total} (critical {critical}, high {high}, medium {medium}, low {low})".format(
            **summary
        )
    )
    return lines


def render_text(result: AnalysisResult) -> str:
    """Render an analysis result as a human-readable report."""
    lines = _header_lines(result)
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    blocks: list[str] = []
    for finding in result.findings:
        blocks.append(
            "\n".join(
                [
                    f"[{finding.severity.upper()}] {finding.rule_id} {finding.title}",
                    f"  Detail: {finding.detail}",
                    f"  MITRE ATT&CK: {finding.mitre} {finding.mitre_title}",
                    f"  Evidence: {json.dumps(finding.evidence, sort_keys=True)}",
                    f"  Fix: {finding.remediation}",
                ]
            )
        )
    return "\n".join(lines) + "\n\n" + "\n\n".join(blocks) + "\n"


def build_report(result: AnalysisResult) -> dict[str, Any]:
    """Build the JSON-serializable report for one result."""
    parsed = result.parsed
    return {
        "tool": "mailprobe",
        "version": __version__,
        "file": result.file,
        "subject": parsed.subject,
        "from": [address.to_dict() for address in parsed.from_addresses],
        "return_path": parsed.return_path,
        "reply_to": [address.to_dict() for address in parsed.reply_to],
        "risk": {"score": result.risk_score(), "level": result.risk_level()},
        "summary": result.summary(),
        "authentication": parsed.auth.to_dict(),
        "received": {
            **parsed.received_summary(),
            "chain": [hop.to_dict() for hop in parsed.received],
        },
        "urls": [url.to_dict() for url in parsed.urls],
        "attachments": [item.to_dict() for item in parsed.attachments],
        "forms": [
            {
                **form.to_dict(),
                "defanged_action": defang_url(form.action) if form.action else "",
            }
            for form in parsed.forms
        ],
        "anchor_mismatches": [
            {**item.to_dict(), "defanged_href": defang_url(item.href)}
            for item in parsed.anchor_mismatches
        ],
        "findings": [finding.to_dict() for finding in result.findings],
    }


def render_json(result: AnalysisResult) -> str:
    """Render an analysis result as indented JSON."""
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: AnalysisResult, fmt: str) -> str:
    """Render a result in the requested format."""
    if fmt == "json":
        return render_json(result)
    if fmt == "text":
        return render_text(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text() -> str:
    """Render the detection rule catalog as text."""
    blocks: list[str] = []
    for rule in RULES:
        blocks.append(
            "\n".join(
                [
                    f"{rule.id} [{rule.severity}] {rule.title}",
                    f"  MITRE ATT&CK: {rule.mitre} {rule.mitre_title}",
                    f"  {rule.description}",
                    f"  Fix: {rule.remediation}",
                ]
            )
        )
    header = f"mailprobe {__version__}: {len(RULES)} detection rules"
    return header + "\n\n" + "\n\n".join(blocks) + "\n"
