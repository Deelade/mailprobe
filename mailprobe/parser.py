"""Raw email parser: headers, authentication evidence, Received chain, body parts."""

from __future__ import annotations

import email
import email.policy
import email.utils
import html
import ipaddress
import re
from dataclasses import replace
from email.parser import BytesParser

from .auth import normalize_header, parse_dkim_signature, summarize_auth
from .htmlscan import scan_html
from .models import (
    Address,
    Attachment,
    AuthSummary,
    DkimSignature,
    MailProbeError,
    ParsedEmail,
    ReceivedHop,
    UrlInfo,
)
from .urls import analyze_url, find_url_strings

INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\[IPv6:([0-9a-fA-F:.]+)\]", re.IGNORECASE)
FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)

DANGEROUS_EXTENSIONS = frozenset(
    {
        "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "ps1",
        "psm1", "hta", "iso", "img", "lnk", "jar", "com", "pif", "cpl",
        "msi", "docm", "xlsm", "pptm", "html", "htm", "xhtml", "svg",
        "wsf", "wsh", "reg", "vhd", "vhdx",
    }
)


def _parse_message(raw: bytes):
    try:
        return BytesParser(policy=email.policy.default).parsebytes(raw)
    except Exception:
        try:
            return BytesParser(policy=email.policy.compat32).parsebytes(raw)
        except Exception as exc:  # pragma: no cover - parser is very tolerant
            raise MailProbeError(f"cannot parse message: {exc}") from exc


def _header_values(msg, name: str) -> list[str]:
    try:
        values = msg.get_all(name) or []
    except Exception:
        return []
    out: list[str] = []
    for value in values:
        try:
            text = normalize_header(str(value))
        except Exception:
            continue
        if text:
            out.append(text)
    return out


def _addresses(values: list[str]) -> tuple[Address, ...]:
    parsed: list[Address] = []
    try:
        pairs = email.utils.getaddresses(values)
    except Exception:
        pairs = []
    for name, addr in pairs:
        addr = addr.strip().lower()
        if not addr:
            continue
        domain = addr.rsplit("@", 1)[1].rstrip(".") if "@" in addr else ""
        parsed.append(
            Address(display=" ".join(name.split()), address=addr, domain=domain)
        )
    return tuple(parsed)


def _parse_return_path(values: list[str]) -> tuple[str, str]:
    if not values:
        return "", ""
    value = values[0].strip()
    if value in ("", "<>"):
        return "", ""
    addr = value.strip("<>").strip().lower()
    if "@" not in addr:
        return addr, ""
    return addr, addr.rsplit("@", 1)[1].rstrip(".")


def _extract_ip(text: str) -> str:
    for match in IPV4_RE.finditer(text):
        try:
            return str(ipaddress.IPv4Address(match.group(0)))
        except ValueError:
            continue
    v6 = IPV6_RE.search(text)
    if v6:
        try:
            return str(ipaddress.IPv6Address(v6.group(1)))
        except ValueError:
            pass
    return ""


def _host_match(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    if not match:
        return ""
    return match.group(1).strip("<>[]").lower().rstrip(".")


def _scope(ip: str, from_host: str) -> str:
    if ip:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        if any(addr in network for network in INTERNAL_NETWORKS):
            return "internal"
        return "external"
    if "localhost" in from_host:
        return "internal"
    return "unknown"


def _parse_received(values: list[str]) -> tuple[ReceivedHop, ...]:
    hops: list[ReceivedHop] = []
    for position, raw in enumerate(values, start=1):
        text = normalize_header(raw)
        ip = _extract_ip(text)
        from_host = _host_match(FROM_RE, text)
        by_host = _host_match(BY_RE, text)
        hops.append(
            ReceivedHop(
                position=position,
                from_host=from_host,
                by_host=by_host,
                ip=ip,
                scope=_scope(ip, from_host),
            )
        )
    # Delivery order is bottom-up (last header first). An external hop that
    # arrives after an internal hop is unusual and marked suspicious.
    seen_internal = False
    suspicious_indexes: set[int] = set()
    for index in range(len(hops) - 1, -1, -1):
        hop = hops[index]
        if hop.scope == "internal":
            seen_internal = True
        elif hop.scope == "external" and seen_internal:
            suspicious_indexes.add(index)
    return tuple(
        replace(hop, suspicious=index in suspicious_indexes)
        for index, hop in enumerate(hops)
    )


def is_dangerous_filename(filename: str) -> bool:
    """True when the file name ends in a commonly abused attachment type."""
    name = (filename or "").strip().lower()
    if "." not in name:
        return False
    extension = name.rsplit(".", 1)[1]
    return extension in DANGEROUS_EXTENSIONS


def _part_text(part) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if payload is None:
        payload = part.get_payload()
        return payload if isinstance(payload, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, UnicodeError):
        return payload.decode("utf-8", errors="replace")


def _body_parts(msg) -> tuple[list[str], list[str], list[Attachment]]:
    text_chunks: list[str] = []
    html_chunks: list[str] = []
    attachments: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = (part.get_content_type() or "text/plain").lower()
        try:
            disposition = (part.get_content_disposition() or "").lower()
        except Exception:
            disposition = ""
        try:
            filename = part.get_filename()
        except Exception:
            filename = None
        if filename is not None:
            filename = " ".join(str(filename).split())
        if filename is not None or disposition == "attachment":
            name = filename or "(unnamed)"
            attachments.append(
                Attachment(
                    filename=name,
                    content_type=ctype,
                    dangerous=is_dangerous_filename(name),
                )
            )
            continue
        if ctype == "text/html":
            html_chunks.append(_part_text(part))
        elif ctype == "text/plain":
            text_chunks.append(_part_text(part))
    return text_chunks, html_chunks, attachments


def parse_email(raw: bytes) -> ParsedEmail:
    """Parse one raw RFC 5322 message into a ParsedEmail."""
    if not raw or not raw.strip():
        raise MailProbeError("empty message")
    msg = _parse_message(raw)

    from_addresses = _addresses(_header_values(msg, "From"))
    reply_to = _addresses(_header_values(msg, "Reply-To"))
    sender = _addresses(_header_values(msg, "Sender"))
    return_path, return_path_domain = _parse_return_path(
        _header_values(msg, "Return-Path")
    )

    subjects = _header_values(msg, "Subject")
    subject = subjects[0] if subjects else ""

    auth: AuthSummary = summarize_auth(
        _header_values(msg, "Authentication-Results"),
        _header_values(msg, "Received-SPF"),
    )
    dkim_signatures: tuple[DkimSignature, ...] = tuple(
        parse_dkim_signature(value) for value in _header_values(msg, "DKIM-Signature")
    )
    received = _parse_received(_header_values(msg, "Received"))

    text_chunks, html_chunks, attachments = _body_parts(msg)

    urls: list[UrlInfo] = []
    seen_urls: set[str] = set()

    def add_url(info: UrlInfo | None) -> None:
        if info is None or info.url in seen_urls:
            return
        seen_urls.add(info.url)
        urls.append(info)

    for chunk in text_chunks:
        for raw_url in find_url_strings(chunk):
            add_url(analyze_url(raw_url, "text"))

    html_text = "\n".join(html_chunks)
    if html_text:
        for raw_url in find_url_strings(html.unescape(html_text)):
            add_url(analyze_url(raw_url, "html"))

    if html_text:
        forms, anchor_mismatches = scan_html(html_text)
    else:
        forms, anchor_mismatches = [], []

    return ParsedEmail(
        subject=subject,
        from_addresses=from_addresses,
        reply_to=reply_to,
        sender=sender,
        return_path=return_path,
        return_path_domain=return_path_domain,
        auth=auth,
        dkim_signatures=dkim_signatures,
        received=received,
        urls=tuple(urls),
        attachments=tuple(attachments),
        forms=tuple(forms),
        anchor_mismatches=tuple(anchor_mismatches),
    )
