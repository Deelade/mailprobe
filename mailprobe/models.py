"""Data models shared by the mailprobe modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_WEIGHT = {"critical": 35, "high": 20, "medium": 10, "low": 5}
RISK_CAP = 100

RISK_LEVELS = (
    (70, "critical"),
    (45, "high"),
    (20, "medium"),
    (1, "low"),
)


class MailProbeError(Exception):
    """Raised when an email file cannot be read or parsed."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    mitre: str
    mitre_title: str
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Address:
    """One mailbox taken from an address header."""

    display: str
    address: str
    domain: str

    def to_dict(self) -> dict[str, str]:
        return {"display": self.display, "address": self.address, "domain": self.domain}


@dataclass(frozen=True)
class DkimSignature:
    """Tags parsed from one DKIM-Signature header."""

    domain: str
    selector: str
    algorithm: str

    def to_dict(self) -> dict[str, str]:
        return {"domain": self.domain, "selector": self.selector, "algorithm": self.algorithm}


@dataclass(frozen=True)
class ReceivedHop:
    """One Received header, classified by IP scope."""

    position: int
    from_host: str
    by_host: str
    ip: str
    scope: str
    suspicious: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "position": self.position,
            "from_host": self.from_host,
            "by_host": self.by_host,
            "ip": self.ip,
            "scope": self.scope,
            "suspicious": self.suspicious,
        }


@dataclass(frozen=True)
class AuthSummary:
    """SPF, DKIM and DMARC results found in authentication headers."""

    spf: tuple[str, ...] = ()
    dkim: tuple[str, ...] = ()
    dmarc: tuple[str, ...] = ()
    header_count: int = 0
    received_spf: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "spf": list(self.spf),
            "dkim": list(self.dkim),
            "dmarc": list(self.dmarc),
            "authentication_results_headers": self.header_count,
            "received_spf": list(self.received_spf),
        }


@dataclass(frozen=True)
class UrlInfo:
    """One URL extracted from the message body."""

    url: str
    defanged: str
    scheme: str
    host: str
    domain: str
    context: str
    ip_literal: bool
    shortener: bool
    punycode: bool
    credential_keywords: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "defanged": self.defanged,
            "scheme": self.scheme,
            "host": self.host,
            "domain": self.domain,
            "context": self.context,
            "ip_literal": self.ip_literal,
            "shortener": self.shortener,
            "punycode": self.punycode,
            "credential_keywords": list(self.credential_keywords),
        }


@dataclass(frozen=True)
class Attachment:
    """One attachment part of the message."""

    filename: str
    content_type: str
    dangerous: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "dangerous": self.dangerous,
        }


@dataclass(frozen=True)
class FormInfo:
    """One HTML form found in the body."""

    action: str
    host: str
    has_password_input: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "host": self.host,
            "has_password_input": self.has_password_input,
        }


@dataclass(frozen=True)
class AnchorMismatch:
    """A link whose visible text claims a different domain than its href."""

    href: str
    host: str
    text: str
    claimed_host: str

    def to_dict(self) -> dict[str, str]:
        return {
            "href": self.href,
            "host": self.host,
            "text": self.text,
            "claimed_host": self.claimed_host,
        }


@dataclass(frozen=True)
class ParsedEmail:
    """Everything mailprobe extracts from one raw message."""

    subject: str
    from_addresses: tuple[Address, ...]
    reply_to: tuple[Address, ...]
    sender: tuple[Address, ...]
    return_path: str
    return_path_domain: str
    auth: AuthSummary
    dkim_signatures: tuple[DkimSignature, ...]
    received: tuple[ReceivedHop, ...]
    urls: tuple[UrlInfo, ...]
    attachments: tuple[Attachment, ...]
    forms: tuple[FormInfo, ...]
    anchor_mismatches: tuple[AnchorMismatch, ...]

    @property
    def primary_from(self) -> Address | None:
        return self.from_addresses[0] if self.from_addresses else None

    def from_domains(self) -> tuple[str, ...]:
        return _unique(a.domain for a in self.from_addresses if a.domain)

    def reply_to_domains(self) -> tuple[str, ...]:
        return _unique(a.domain for a in self.reply_to if a.domain)

    def sender_domains(self) -> tuple[str, ...]:
        return _unique(a.domain for a in self.sender if a.domain)

    def url_domains(self) -> tuple[str, ...]:
        return _unique(u.domain for u in self.urls if u.domain)

    def received_summary(self) -> dict[str, int]:
        counts = {"hops": len(self.received)}
        for scope in ("internal", "external", "unknown"):
            counts[scope] = sum(1 for h in self.received if h.scope == scope)
        counts["suspicious"] = sum(1 for h in self.received if h.suspicious)
        return counts


@dataclass(frozen=True)
class Finding:
    """One rule hit on one message."""

    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    mitre: str
    mitre_title: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "mitre": {"id": self.mitre, "name": self.mitre_title},
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class AnalysisResult:
    """Result of analyzing one message."""

    file: str
    parsed: ParsedEmail
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def risk_score(self) -> int:
        score = sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)
        return min(score, RISK_CAP)

    def risk_level(self) -> str:
        score = self.risk_score()
        if score <= 0:
            return "none"
        for threshold, level in RISK_LEVELS:
            if score >= threshold:
                return level
        return "low"

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(v for v in values if v))
