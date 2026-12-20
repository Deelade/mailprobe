"""Detection rule catalog and evaluation."""

from __future__ import annotations

import re
from typing import Any, Callable

from .models import Finding, ParsedEmail, Rule, SEVERITY_RANK
from .urls import defang_url, is_punycode, lookalike_brand, registrable_domain

EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

URGENT_PHRASES = (
    "verify your account",
    "urgent",
    "action required",
    "password",
    "account suspended",
    "suspended",
    "immediate action",
    "final notice",
    "wire transfer",
    "gift card",
    "confirm your identity",
    "unusual sign-in",
    "unusual activity",
    "expires today",
    "expiring",
    "payment failed",
    "update your payment",
    "click here",
    "act now",
    "limited time",
    "security alert",
    "unauthorized login",
    "invoice attached",
    "direct deposit",
    "reactivate",
    "account will be closed",
    "last warning",
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="PHISH-001",
        title="SPF failure",
        severity="high",
        description="SPF verification reports fail or softfail for the sending host.",
        remediation=(
            "Publish or fix the SPF record for the sending domain and reject "
            "SPF failures at the gateway."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("authentication", "spf"),
    ),
    Rule(
        id="PHISH-002",
        title="DKIM failure",
        severity="high",
        description="DKIM verification reports fail or permerror for at least one signature.",
        remediation=(
            "Rotate the DKIM key, check the DNS record for the selector and "
            "re-sign the message before sending."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("authentication", "dkim"),
    ),
    Rule(
        id="PHISH-003",
        title="DMARC failure",
        severity="high",
        description="DMARC verification reports fail for the From domain.",
        remediation=(
            "Align SPF and DKIM with the From domain, and enforce DMARC "
            "(p=reject) on domains that should never be spoofed."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("authentication", "dmarc"),
    ),
    Rule(
        id="PHISH-004",
        title="No authentication results",
        severity="low",
        description="No SPF, DKIM or DMARC verification results are present in the headers.",
        remediation=(
            "Add Authentication-Results or Received-SPF headers at the receiving "
            "gateway so downstream tools can evaluate the message."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("authentication", "headers"),
    ),
    Rule(
        id="PHISH-005",
        title="DKIM signature not verified",
        severity="low",
        description="The message carries a DKIM-Signature header but no DKIM verification result.",
        remediation=(
            "Check why the gateway did not verify the signature; missing "
            "verification leaves the message unsigned from the reader's view."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("authentication", "dkim"),
    ),
    Rule(
        id="PHISH-006",
        title="Envelope sender domain mismatch",
        severity="high",
        description="The Return-Path or Sender domain does not match the From domain.",
        remediation=(
            "Treat as a spoofing signal: confirm the sender through a separate "
            "channel and align Return-Path with From for legitimate bulk mail."
        ),
        mitre="T1656",
        mitre_title="Impersonation",
        tags=("identity", "envelope"),
    ),
    Rule(
        id="PHISH-007",
        title="Reply-To domain mismatch",
        severity="medium",
        description="Reply-To points to a different registrable domain than From.",
        remediation=(
            "Verify the Reply-To domain; block or challenge messages whose "
            "replies leave the From domain."
        ),
        mitre="T1656",
        mitre_title="Impersonation",
        tags=("identity", "headers"),
    ),
    Rule(
        id="PHISH-008",
        title="Display name address mismatch",
        severity="medium",
        description="The From display name contains an email address that differs from the From address.",
        remediation=(
            "Treat as impersonation: flag the sender and check the real address "
            "before you reply."
        ),
        mitre="T1656",
        mitre_title="Impersonation",
        tags=("identity", "headers"),
    ),
    Rule(
        id="PHISH-009",
        title="Punycode domain",
        severity="high",
        description="A domain in an address or URL contains an xn-- punycode label.",
        remediation=(
            "Decode the internationalized domain and compare it with the real "
            "brand domain; block it when it is not expected."
        ),
        mitre="T1583.001",
        mitre_title="Acquire Infrastructure: Domains",
        tags=("domain", "masquerading"),
    ),
    Rule(
        id="PHISH-010",
        title="Lookalike brand domain",
        severity="high",
        description="A domain in an address or URL closely resembles a well-known brand domain.",
        remediation=(
            "Do not sign in through the link. Open the brand site by typing its "
            "domain, then report the message."
        ),
        mitre="T1583.001",
        mitre_title="Acquire Infrastructure: Domains",
        tags=("domain", "masquerading"),
    ),
    Rule(
        id="PHISH-011",
        title="IP-literal URL host",
        severity="high",
        description="A URL uses an IP address literal as its host instead of a domain name.",
        remediation=(
            "Block or isolate the link; legitimate services rarely link to raw "
            "IP addresses."
        ),
        mitre="T1566.002",
        mitre_title="Spearphishing Link",
        tags=("url", "network"),
    ),
    Rule(
        id="PHISH-012",
        title="URL shortener",
        severity="low",
        description="A URL uses a known link-shortening service that hides the final destination.",
        remediation="Expand the link in a sandbox before you open it.",
        mitre="T1566.002",
        mitre_title="Spearphishing Link",
        tags=("url", "network"),
    ),
    Rule(
        id="PHISH-013",
        title="Credential keywords in URL",
        severity="medium",
        description="A URL path or query contains words common in credential-harvest pages.",
        remediation=(
            "Open the site only through a known address; check the domain and "
            "never enter credentials from a mail link."
        ),
        mitre="T1566.002",
        mitre_title="Spearphishing Link",
        tags=("url", "credential"),
    ),
    Rule(
        id="PHISH-014",
        title="Deceptive link text",
        severity="medium",
        description="Link text names a different domain than the href target.",
        remediation=(
            "Treat the message as phishing: the visible link was made to look "
            "like another site."
        ),
        mitre="T1566.002",
        mitre_title="Spearphishing Link",
        tags=("url", "html"),
    ),
    Rule(
        id="PHISH-015",
        title="Urgent subject wording",
        severity="medium",
        description=(
            "The subject contains wording that pushes the reader to act fast or "
            "mentions credentials or payment."
        ),
        remediation=(
            "Slow down: check the sender and the authentication results before "
            "any action."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("subject", "social-engineering"),
    ),
    Rule(
        id="PHISH-016",
        title="HTML form in message body",
        severity="medium",
        description="The HTML body contains a form, which can collect credentials inside the mail itself.",
        remediation=(
            "Do not submit data into forms inside email messages; open the "
            "service directly."
        ),
        mitre="T1566.002",
        mitre_title="Spearphishing Link",
        tags=("html", "credential"),
    ),
    Rule(
        id="PHISH-017",
        title="Suspicious Received chain",
        severity="low",
        description=(
            "A Received header shows an external hop after an internal hop, "
            "which is unusual for normal delivery."
        ),
        remediation=(
            "Review the full Received chain and your mail gateway logs for the "
            "message ID."
        ),
        mitre="T1566",
        mitre_title="Phishing",
        tags=("headers", "received"),
    ),
    Rule(
        id="PHISH-018",
        title="Dangerous attachment",
        severity="high",
        description="An attachment uses a file type that often carries code or active content.",
        remediation=(
            "Do not open the attachment; scan it in a sandbox and confirm with "
            "the sender through a separate channel."
        ),
        mitre="T1566.001",
        mitre_title="Spearphishing Attachment",
        tags=("attachment", "malware"),
    ),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}

CheckResult = tuple[str, dict[str, Any]]
Check = Callable[[ParsedEmail], CheckResult | None]


def _defang_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


def _all_domains(parsed: ParsedEmail) -> list[str]:
    domains: list[str] = []
    groups: list[tuple[str, ...]] = [
        parsed.from_domains(),
        parsed.reply_to_domains(),
        parsed.sender_domains(),
        (parsed.return_path_domain,) if parsed.return_path_domain else (),
        parsed.url_domains(),
    ]
    for group in groups:
        for domain in group:
            if domain and domain not in domains:
                domains.append(domain)
    return domains


def _contains_phrase(text: str, phrase: str) -> bool:
    if " " in phrase:
        return phrase in text
    return re.search(r"\b" + re.escape(phrase) + r"\b", text) is not None


def check_spf_failure(parsed: ParsedEmail) -> CheckResult | None:
    failing = [r for r in parsed.auth.spf if r in ("fail", "softfail")]
    if not failing:
        return None
    detail = f"SPF verification reports {', '.join(dict.fromkeys(failing))} for the sending host."
    return detail, {"spf_results": list(parsed.auth.spf)}


def check_dkim_failure(parsed: ParsedEmail) -> CheckResult | None:
    failing = [r for r in parsed.auth.dkim if r in ("fail", "permerror")]
    if not failing:
        return None
    detail = f"DKIM verification reports {', '.join(dict.fromkeys(failing))} for at least one signature."
    return detail, {"dkim_results": list(parsed.auth.dkim)}


def check_dmarc_failure(parsed: ParsedEmail) -> CheckResult | None:
    if "fail" not in parsed.auth.dmarc:
        return None
    detail = "DMARC verification reports fail for the From domain."
    return detail, {"dmarc_results": list(parsed.auth.dmarc)}


def check_no_auth_results(parsed: ParsedEmail) -> CheckResult | None:
    if parsed.auth.spf or parsed.auth.dkim or parsed.auth.dmarc:
        return None
    detail = "The message has no SPF, DKIM or DMARC verification results."
    return detail, {
        "authentication_results_headers": parsed.auth.header_count,
        "received_spf_headers": len(parsed.auth.received_spf),
    }


def check_dkim_unverified(parsed: ParsedEmail) -> CheckResult | None:
    if not parsed.dkim_signatures:
        return None
    verified = [r for r in parsed.auth.dkim if r in ("pass", "fail", "permerror", "temperror")]
    if verified:
        return None
    count = len(parsed.dkim_signatures)
    detail = f"The message has {count} DKIM-Signature header(s) but no verified DKIM result."
    return detail, {
        "signatures": [signature.to_dict() for signature in parsed.dkim_signatures],
        "dkim_results": list(parsed.auth.dkim),
    }


def check_envelope_mismatch(parsed: ParsedEmail) -> CheckResult | None:
    from_domains = parsed.from_domains()
    if not from_domains:
        return None
    envelope: list[tuple[str, str]] = []
    if parsed.return_path_domain:
        envelope.append(("Return-Path", parsed.return_path_domain))
    for address in parsed.sender:
        if address.domain:
            envelope.append(("Sender", address.domain))
    if not envelope:
        return None
    from_registrable = {registrable_domain(d) for d in from_domains}
    mismatches: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for source, domain in envelope:
        if registrable_domain(domain) in from_registrable:
            continue
        key = (source, domain)
        if key in seen:
            continue
        seen.add(key)
        mismatches.append({"source": source, "domain": domain})
    if not mismatches:
        return None
    listed = ", ".join(f"{item['source']} {item['domain']}" for item in mismatches)
    detail = f"Envelope sender ({listed}) does not match the From domain {', '.join(from_domains)}."
    return detail, {
        "from_domains": list(from_domains),
        "return_path_domain": parsed.return_path_domain,
        "sender_domains": list(parsed.sender_domains()),
        "mismatches": mismatches,
    }


def check_reply_to_mismatch(parsed: ParsedEmail) -> CheckResult | None:
    from_domains = parsed.from_domains()
    reply_domains = parsed.reply_to_domains()
    if not from_domains or not reply_domains:
        return None
    from_registrable = {registrable_domain(d) for d in from_domains}
    off_domain = [d for d in reply_domains if registrable_domain(d) not in from_registrable]
    if not off_domain:
        return None
    detail = f"Reply-To domain {', '.join(off_domain)} differs from the From domain {', '.join(from_domains)}."
    return detail, {
        "from_domains": list(from_domains),
        "reply_to_domains": list(reply_domains),
    }


def check_display_name_mismatch(parsed: ParsedEmail) -> CheckResult | None:
    mismatches: list[dict[str, str]] = []
    for address in parsed.from_addresses:
        if not address.display:
            continue
        for claimed in EMAIL_IN_TEXT_RE.findall(address.display):
            claimed = claimed.lower()
            if claimed != address.address:
                mismatches.append(
                    {"display": address.display, "address": address.address, "claimed": claimed}
                )
    if not mismatches:
        return None
    detail = f"The display name shows {mismatches[0]['claimed']} but the From address is {mismatches[0]['address']}."
    return detail, {"mismatches": mismatches}


def check_punycode_domain(parsed: ParsedEmail) -> CheckResult | None:
    domains = [d for d in _all_domains(parsed) if is_punycode(d)]
    if not domains:
        return None
    detail = f"Punycode domain in message: {', '.join(_defang_domain(d) for d in domains)}."
    return detail, {"domains": domains}


def check_lookalike_domain(parsed: ParsedEmail) -> CheckResult | None:
    matches: list[dict[str, str]] = []
    for domain in _all_domains(parsed):
        brand = lookalike_brand(domain)
        if brand:
            matches.append({"domain": domain, "brand": brand})
    if not matches:
        return None
    detail = "; ".join(
        f"{item['domain']} resembles {item['brand']}" for item in matches
    ) + "."
    return detail, {"matches": matches}


def check_ip_literal_urls(parsed: ParsedEmail) -> CheckResult | None:
    hits = [url for url in parsed.urls if url.ip_literal]
    if not hits:
        return None
    detail = f"{len(hits)} URL(s) use an IP address literal as the host."
    return detail, {"urls": [url.defanged for url in hits]}


def check_url_shorteners(parsed: ParsedEmail) -> CheckResult | None:
    hits = [url for url in parsed.urls if url.shortener]
    if not hits:
        return None
    detail = f"{len(hits)} URL(s) use a link-shortening service."
    return detail, {"urls": [url.defanged for url in hits]}


def check_credential_keywords(parsed: ParsedEmail) -> CheckResult | None:
    hits = [url for url in parsed.urls if url.credential_keywords]
    if not hits:
        return None
    detail = f"Credential-related keywords appear in {len(hits)} URL(s)."
    return detail, {
        "urls": [
            {"url": url.defanged, "keywords": list(url.credential_keywords)}
            for url in hits
        ]
    }


def check_anchor_mismatch(parsed: ParsedEmail) -> CheckResult | None:
    if not parsed.anchor_mismatches:
        return None
    detail = f"{len(parsed.anchor_mismatches)} link(s) show text that names a different domain than the link target."
    return detail, {
        "anchors": [
            {
                "href": defang_url(item.href),
                "host": item.host,
                "claimed_host": item.claimed_host,
                "text": item.text,
            }
            for item in parsed.anchor_mismatches
        ]
    }


def check_urgent_subject(parsed: ParsedEmail) -> CheckResult | None:
    subject = (parsed.subject or "").lower()
    if not subject:
        return None
    matched = [phrase for phrase in URGENT_PHRASES if _contains_phrase(subject, phrase)]
    if not matched:
        return None
    quoted = ", ".join(f'"{phrase}"' for phrase in matched)
    detail = f"The subject contains wording common in phishing: {quoted}."
    return detail, {"subject": parsed.subject, "matches": matched}


def check_html_form(parsed: ParsedEmail) -> CheckResult | None:
    if not parsed.forms:
        return None
    total = len(parsed.forms)
    password_forms = sum(1 for form in parsed.forms if form.has_password_input)
    detail = f"The HTML body contains {total} form(s); {password_forms} request a password."
    return detail, {
        "forms": [
            {
                "action": defang_url(form.action) if form.action else "",
                "host": form.host,
                "has_password_input": form.has_password_input,
            }
            for form in parsed.forms
        ]
    }


def check_suspicious_received(parsed: ParsedEmail) -> CheckResult | None:
    hits = [hop for hop in parsed.received if hop.suspicious]
    if not hits:
        return None
    positions = ", ".join(str(hop.position) for hop in hits)
    detail = f"Received chain has an external hop after an internal hop (position {positions})."
    return detail, {
        "suspicious_positions": [hop.position for hop in hits],
        "hops": [hop.to_dict() for hop in parsed.received],
    }


def check_dangerous_attachment(parsed: ParsedEmail) -> CheckResult | None:
    hits = [item for item in parsed.attachments if item.dangerous]
    if not hits:
        return None
    names = ", ".join(item.filename for item in hits)
    detail = f"Attachment {names} uses a dangerous file type."
    return detail, {
        "attachments": [
            {
                "filename": item.filename,
                "extension": item.filename.rsplit(".", 1)[-1].lower(),
            }
            for item in hits
        ]
    }


CHECKS: dict[str, Check] = {
    "PHISH-001": check_spf_failure,
    "PHISH-002": check_dkim_failure,
    "PHISH-003": check_dmarc_failure,
    "PHISH-004": check_no_auth_results,
    "PHISH-005": check_dkim_unverified,
    "PHISH-006": check_envelope_mismatch,
    "PHISH-007": check_reply_to_mismatch,
    "PHISH-008": check_display_name_mismatch,
    "PHISH-009": check_punycode_domain,
    "PHISH-010": check_lookalike_domain,
    "PHISH-011": check_ip_literal_urls,
    "PHISH-012": check_url_shorteners,
    "PHISH-013": check_credential_keywords,
    "PHISH-014": check_anchor_mismatch,
    "PHISH-015": check_urgent_subject,
    "PHISH-016": check_html_form,
    "PHISH-017": check_suspicious_received,
    "PHISH-018": check_dangerous_attachment,
}


def evaluate(parsed: ParsedEmail) -> tuple[Finding, ...]:
    """Run every rule on a parsed message; findings are sorted by severity."""
    findings: list[Finding] = []
    for rule in RULES:
        result = CHECKS[rule.id](parsed)
        if result is None:
            continue
        detail, evidence = result
        findings.append(
            Finding(
                rule_id=rule.id,
                severity=rule.severity,
                title=rule.title,
                detail=detail,
                remediation=rule.remediation,
                mitre=rule.mitre,
                mitre_title=rule.mitre_title,
                evidence=evidence,
            )
        )
    findings.sort(key=lambda finding: (-SEVERITY_RANK[finding.severity], finding.rule_id))
    return tuple(findings)
