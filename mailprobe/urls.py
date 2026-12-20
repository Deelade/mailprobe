"""URL extraction, defanging and domain classification helpers."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit

from .models import UrlInfo

URL_RE = re.compile(
    r"(?:(?:https?|ftp)://\[[0-9A-Fa-f:.]+\][^\s<>\"'`()\[\]{}]*"
    r"|(?:(?:https?|ftp)://|www\.)[^\s<>\"'`()\[\]{}]+)",
    re.IGNORECASE,
)
TRAILING_PUNCTUATION = ".,;:!?&"

MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "co.jp", "ne.jp", "or.jp",
        "com.au", "net.au", "org.au",
        "co.nz", "com.br", "com.mx", "co.in", "com.cn", "com.sg",
        "co.za", "com.tr", "com.hk", "co.kr", "com.tw", "com.ar",
        "com.co", "com.my", "com.ph", "com.vn", "co.id", "co.th",
        "com.pl", "com.ua", "com.ru",
    }
)

SHORTENER_HOSTS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "cutt.ly", "rb.gy", "shorturl.at", "buff.ly", "rebrand.ly",
        "tiny.cc", "lnkd.in", "s.id", "bl.ink", "t.ly", "v.gd",
        "qrco.de", "shorte.st", "adf.ly", "bit.do", "soo.gd",
        "clck.ru", "u.to",
    }
)

CREDENTIAL_KEYWORDS = (
    "login", "logon", "signin", "sign-in", "sign_in", "verify",
    "verification", "account", "password", "passwd", "secure",
    "security", "update", "confirm", "unlock", "suspended", "billing",
    "invoice", "payment", "wallet", "webscr", "authenticate", "auth",
    "session", "validate", "recover", "recovery",
)
CREDENTIAL_RE = re.compile(
    r"\b(" + "|".join(re.escape(word) for word in CREDENTIAL_KEYWORDS) + r")\b"
)

BRANDS = (
    "paypal.com", "microsoft.com", "google.com", "apple.com", "amazon.com",
    "github.com", "facebook.com", "instagram.com", "netflix.com",
    "dropbox.com", "docusign.com", "chase.com", "bankofamerica.com",
    "wellsfargo.com", "citibank.com", "outlook.com", "office.com",
    "adobe.com", "linkedin.com", "coinbase.com", "binance.com", "hsbc.com",
    "barclays.co.uk", "steampowered.com", "icloud.com",
)

LURE_WORDS = (
    "secure", "security", "login", "signin", "sign-in", "verify",
    "verification", "account", "update", "support", "service", "billing",
    "invoice", "payment", "auth", "recovery", "recover", "unlock", "help",
    "alert", "notify", "notice", "portal", "online", "team", "office",
    "share", "cloud", "safe", "confirm", "id",
)

KNOWN_GOOD = frozenset(
    {
        "microsoftonline.com", "googleapis.com", "googleusercontent.com",
        "gstatic.com", "github.io", "githubusercontent.com", "paypal.me",
        "apple-cloudkit.com", "icloud-content.com",
    }
)


def registrable_domain(host: str) -> str:
    """Return the approximate registrable domain for a host name."""
    host = (host or "").lower().strip(".")
    if not host:
        return ""
    if _is_ip(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _split_registrable(domain: str) -> tuple[str, str]:
    """Split a registrable domain into its second-level label and suffix."""
    labels = [label for label in domain.split(".") if label]
    if len(labels) < 2:
        return (labels[0] if labels else ""), ""
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return labels[-3], last_two
    return labels[-2], labels[-1]


def defang_url(url: str) -> str:
    """Make a URL safe to print: hxxp scheme and bracketed dots in the host."""
    match = re.match(r"^([a-z][a-z0-9+.-]*)://", url, re.IGNORECASE)
    if match:
        scheme = match.group(1).lower()
        prefix = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(
            scheme, scheme + "-blocked"
        ) + "://"
        rest = url[match.end():]
    else:
        prefix = ""
        rest = url
    cut = len(rest)
    for separator in "/?#":
        index = rest.find(separator)
        if index != -1 and index < cut:
            cut = index
    host = rest[:cut].replace(".", "[.]")
    return prefix + host + rest[cut:]


def find_url_strings(text: str) -> list[str]:
    """Find candidate URLs in plain text, without trailing punctuation."""
    found: list[str] = []
    for match in URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(TRAILING_PUNCTUATION)
        if url and ("." in url or "://[" in url):
            found.append(url)
    return found


NON_HTTP_SCHEME_RE = re.compile(
    r"^(?:mailto|javascript|data|tel|sms|callto|about|file):", re.IGNORECASE
)


def _split_url(url: str):
    raw = (url or "").strip()
    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*)://", raw, re.IGNORECASE)
    if scheme_match:
        scheme_value = scheme_match.group(1).lower()
        candidate = raw
        scheme = scheme_value
    elif NON_HTTP_SCHEME_RE.match(raw):
        return "", "", "", ""
    elif raw.startswith("//"):
        candidate = "http:" + raw
        scheme = ""
    else:
        candidate = "http://" + raw
        scheme = ""
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return "", "", "", ""
    path_and_query = parsed.path
    if parsed.query:
        path_and_query += "?" + parsed.query
    return scheme, host, parsed.netloc, path_and_query


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_ip_literal(host: str) -> bool:
    """True when the host is an IPv4 or IPv6 address literal."""
    return _is_ip(host)


def is_punycode(host: str) -> bool:
    """True when any host label is an IDN punycode label (xn--)."""
    return any(label.startswith("xn--") for label in (host or "").lower().split("."))


def credential_keywords(url: str) -> tuple[str, ...]:
    """Return credential-related keywords found in the URL path or query."""
    _, _, _, path_and_query = _split_url(url)
    decoded = unquote(path_and_query).lower()
    return tuple(dict.fromkeys(m.group(1) for m in CREDENTIAL_RE.finditer(decoded)))


def edit_distance(left: str, right: str) -> int:
    """Levenshtein distance between two short strings."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + cost,
                )
            )
        previous = current
    return previous[-1]


def lookalike_brand(domain: str) -> str | None:
    """Return the brand domain that ``domain`` resembles, or None."""
    candidate = registrable_domain(domain)
    if not candidate or _is_ip(candidate) or candidate in KNOWN_GOOD:
        return None
    cand_label, _ = _split_registrable(candidate)
    for brand in BRANDS:
        if candidate == brand:
            continue
        brand_label, _ = _split_registrable(brand)
        if cand_label == brand_label:
            return brand
        if len(brand_label) >= 4 and edit_distance(cand_label, brand_label) <= 1:
            return brand
        if brand_label in cand_label:
            extra = cand_label.replace(brand_label, "", 1)
            if extra.startswith("-") or extra.endswith("-"):
                return brand
            if any(lure in extra for lure in LURE_WORDS):
                return brand
    return None


def analyze_url(url: str, context: str = "text") -> UrlInfo | None:
    """Classify one URL. Returns None when no host can be extracted."""
    scheme, host, _, _ = _split_url(url)
    if not host:
        return None
    shortener = host.removeprefix("www.") in SHORTENER_HOSTS
    return UrlInfo(
        url=url,
        defanged=defang_url(url),
        scheme=scheme,
        host=host,
        domain=registrable_domain(host),
        context=context,
        ip_literal=is_ip_literal(host),
        shortener=shortener,
        punycode=is_punycode(host),
        credential_keywords=credential_keywords(url),
    )


def extract_urls(text: str, context: str) -> list[UrlInfo]:
    """Extract and classify URLs from one body part."""
    results: list[UrlInfo] = []
    for raw in find_url_strings(text):
        info = analyze_url(raw, context)
        if info is not None:
            results.append(info)
    return results


def host_of(url: str) -> str:
    """Return the lowercase host name of a URL or empty string."""
    return _split_url(url)[1]
