# MailProbe

[![CI](https://github.com/Deelade/mailprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/mailprobe/actions/workflows/ci.yml)

Phishing and email-authentication header analyzer for raw `.eml` files. MailProbe reads the headers and body of a message offline, checks SPF, DKIM and DMARC results, inspects the Received chain and sender identity, extracts and defangs URLs, scans HTML for forms and deceptive links, and reports findings with 18 rules mapped to MITRE ATT&CK techniques and a deterministic risk score. Written in Python 3.10+ with zero external dependencies.

## Why

Phishing mail often arrives from a lookalike domain, a spoofed envelope sender or a link that hides its real destination behind text or a shortener. Authentication headers, Return-Path, Reply-To, Received hops and the HTML body all carry evidence. MailProbe puts that evidence in one report so a person or a CI job can triage a suspicious message in the terminal.

## How it works

1. **Parse** the raw message with the Python standard library: headers (unfolded and RFC 2047 decoded), addresses, Return-Path, DKIM-Signature tags, MIME parts and attachments.
2. **Read authentication evidence**: `Authentication-Results` (`spf=`, `dkim=`, `dmarc=`) and `Received-SPF` headers. MailProbe reports the results written in the headers; it does not run DNS or cryptographic checks.
3. **Classify the Received chain**: count hops, mark each hop internal or external from the IP address, and flag an external hop that follows an internal hop.
4. **Extract URLs** from text and HTML, defang them for the report (`hxxp`, `[.]`), and classify host type, shorteners, punycode labels, credential keywords and HTML form/link tricks.
5. **Evaluate 18 rules**, score the message (weights by severity, capped at 100) and render text or JSON.

## Requirements

Python 3.10 or newer. No third-party packages. No network access.

## Usage

Run from the repository root:

```
python -m mailprobe analyze FILE [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m mailprobe rules
python -m mailprobe --version
```

`--min-severity` sets the lowest finding severity that makes the exit code `1`. The default is `medium`. The report always lists every finding; the threshold only controls the exit code.

### Example: clean message

```
$ python -m mailprobe analyze examples/clean.eml
mailprobe 1.0.0: examples/clean.eml
From: Alice Rivera <alice@example.org>
Subject: Quarterly report and next week's review
Risk: 0/100 (none)
Authentication: spf=pass dkim=pass dmarc=pass
Received hops: 2 (internal 0, external 2, unknown 0, suspicious 0)
URLs: 1, attachments: 0, forms: 0
Findings: 0 (critical 0, high 0, medium 0, low 0)

No findings.
```

This run exits with code `0`.

### Example: spoofed sender

```
$ python -m mailprobe analyze examples/spoof.eml
mailprobe 1.0.0: examples/spoof.eml
From: PayPal Billing <billing@paypa1.com>
Subject: Urgent: verify your account today
Risk: 100/100 (critical)
Authentication: spf=fail dkim=none dmarc=fail
Received hops: 3 (internal 1, external 2, unknown 0, suspicious 0)
URLs: 0, attachments: 0, forms: 0
Findings: 6 (critical 0, high 4, medium 2, low 0)

[HIGH] PHISH-001 SPF failure
  Detail: SPF verification reports fail for the sending host.
  MITRE ATT&CK: T1566 Phishing
  Evidence: {"spf_results": ["fail"]}
  Fix: Publish or fix the SPF record for the sending domain and reject SPF failures at the gateway.

[HIGH] PHISH-003 DMARC failure
  Detail: DMARC verification reports fail for the From domain.
  MITRE ATT&CK: T1566 Phishing
  Evidence: {"dmarc_results": ["fail"]}
  Fix: Align SPF and DKIM with the From domain, and enforce DMARC (p=reject) on domains that should never be spoofed.

[HIGH] PHISH-006 Envelope sender domain mismatch
  Detail: Envelope sender (Return-Path mail-relay.net) does not match the From domain paypa1.com.
  MITRE ATT&CK: T1656 Impersonation
  Evidence: {"from_domains": ["paypa1.com"], "mismatches": [{"domain": "mail-relay.net", "source": "Return-Path"}], "return_path_domain": "mail-relay.net", "sender_domains": []}
  Fix: Treat as a spoofing signal: confirm the sender through a separate channel and align Return-Path with From for legitimate bulk mail.

[HIGH] PHISH-010 Lookalike brand domain
  Detail: paypa1.com resembles paypal.com; paypal-secure.net resembles paypal.com.
  MITRE ATT&CK: T1583.001 Acquire Infrastructure: Domains
  Evidence: {"matches": [{"brand": "paypal.com", "domain": "paypa1.com"}, {"brand": "paypal.com", "domain": "paypal-secure.net"}]}
  Fix: Do not sign in through the link. Open the brand site by typing its domain, then report the message.

[MEDIUM] PHISH-007 Reply-To domain mismatch
  Detail: Reply-To domain paypal-secure.net differs from the From domain paypa1.com.
  MITRE ATT&CK: T1656 Impersonation
  Evidence: {"from_domains": ["paypa1.com"], "reply_to_domains": ["paypal-secure.net"]}
  Fix: Verify the Reply-To domain; block or challenge messages whose replies leave the From domain.

[MEDIUM] PHISH-015 Urgent subject wording
  Detail: The subject contains wording common in phishing: "verify your account", "urgent".
  MITRE ATT&CK: T1566 Phishing
  Evidence: {"matches": ["verify your account", "urgent"], "subject": "Urgent: verify your account today"}
  Fix: Slow down: check the sender and the authentication results before any action.
```

This run exits with code `1`. With `--min-severity critical` it exits with code `0`, because no finding has critical severity (the risk level is critical, but rule severities are high and medium).

### Example: phishing with passing authentication

```
$ python -m mailprobe analyze examples/phishing.eml
mailprobe 1.0.0: examples/phishing.eml
From: Microsoft Account Team <no-reply@microsoft-verify.com>
Subject: Action required: your password expires today
Risk: 100/100 (critical)
Authentication: spf=pass dkim=pass dmarc=pass
Received hops: 2 (internal 1, external 1, unknown 0, suspicious 0)
URLs: 5, attachments: 1, forms: 1
Findings: 10 (critical 0, high 4, medium 5, low 1)

[HIGH] PHISH-009 Punycode domain
  Detail: Punycode domain in message: xn--mcrosoft-5za[.]com.
  MITRE ATT&CK: T1583.001 Acquire Infrastructure: Domains
  Evidence: {"domains": ["xn--mcrosoft-5za.com"]}
  Fix: Decode the internationalized domain and compare it with the real brand domain; block it when it is not expected.
...
[MEDIUM] PHISH-016 HTML form in message body
  Detail: The HTML body contains 1 form(s); 1 request a password.
  MITRE ATT&CK: T1566.002 Spearphishing Link
  Evidence: {"forms": [{"action": "hxxp://198[.]51[.]100[.]23/login/verify.php", "has_password_input": true, "host": "198.51.100.23"}]}
  Fix: Do not submit data into forms inside email messages; open the service directly.

[LOW] PHISH-012 URL shortener
  Detail: 1 URL(s) use a link-shortening service.
  MITRE ATT&CK: T1566.002 Spearphishing Link
  Evidence: {"urls": ["hxxps://bit[.]ly/3xYzAbC"]}
  Fix: Expand the link in a sandbox before you open it.
```

The message passes SPF, DKIM and DMARC because the attacker controls `microsoft-verify.com`, yet it still scores 100/100. Findings in order: PHISH-009, PHISH-010, PHISH-011, PHISH-018 (high); PHISH-007, PHISH-013, PHISH-014, PHISH-015, PHISH-016 (medium); PHISH-012 (low).

### Bundled examples

| File | What it contains | Findings | Risk | Exit (default threshold) |
| --- | --- | --- | --- | --- |
| `examples/clean.eml` | aligned sender, passing SPF/DKIM/DMARC, two external hops, one plain report link | 0 | 0/100 (none) | 0 |
| `examples/spoof.eml` | SPF/DMARC fail, Return-Path and Reply-To mismatch, lookalike `paypa1.com`, urgent subject | 6 (4 high, 2 medium) | 100/100 (critical) | 1 |
| `examples/phishing.eml` | passing auth on a lookalike domain, Reply-To mismatch, IP-literal links, bit.ly, punycode mirror, deceptive anchor, HTML password form, dangerous `.html` attachment | 10 (4 high, 5 medium, 1 low) | 100/100 (critical) | 1 |

### JSON output

```
$ python -m mailprobe analyze examples/phishing.eml --format json
{
  "tool": "mailprobe",
  "version": "1.0.0",
  "file": "examples/phishing.eml",
  "subject": "Action required: your password expires today",
  "from": [
    {
      "display": "Microsoft Account Team",
      "address": "no-reply@microsoft-verify.com",
      "domain": "microsoft-verify.com"
    }
  ],
  "return_path": "no-reply@microsoft-verify.com",
  "reply_to": [
    {
      "display": "Helpdesk",
      "address": "helpdesk@outlook-verify.net",
      "domain": "outlook-verify.net"
    }
  ],
  "risk": {
    "score": 100,
    "level": "critical"
  },
  "summary": {
    "total": 10,
    "critical": 0,
    "high": 4,
    "medium": 5,
    "low": 1
  },
  "authentication": {
    "spf": ["pass"],
    "dkim": ["pass"],
    "dmarc": ["pass"],
    "authentication_results_headers": 1,
    "received_spf": []
  },
  "received": {
    "hops": 2,
    "internal": 1,
    "external": 1,
    "unknown": 0,
    "suspicious": 0,
    "chain": [
      {
        "position": 1,
        "from_host": "mx.company.example",
        "by_host": "mail.company.example",
        "ip": "10.20.30.40",
        "scope": "internal",
        "suspicious": false
      },
      {
        "position": 2,
        "from_host": "outbound.mailhost.example",
        "by_host": "mx.company.example",
        "ip": "192.0.2.18",
        "scope": "external",
        "suspicious": false
      }
    ]
  },
  "urls": [...],
  "attachments": [
    {
      "filename": "Invoice_2026.html",
      "content_type": "text/html",
      "dangerous": true
    }
  ],
  "forms": [
    {
      "action": "http://198.51.100.23/login/verify.php",
      "host": "198.51.100.23",
      "has_password_input": true,
      "defanged_action": "hxxp://198[.]51[.]100[.]23/login/verify.php"
    }
  ],
  "anchor_mismatches": [
    {
      "href": "http://198.51.100.23/login/verify.php?account=update",
      "host": "198.51.100.23",
      "text": "https://www.microsoft.com/account",
      "claimed_host": "www.microsoft.com",
      "defanged_href": "hxxp://198[.]51[.]100[.]23/login/verify.php?account=update"
    }
  ],
  "findings": [...]
}
```

Abbreviated parts are marked `[...]`. Each entry in `urls` has `url`, `defanged`, `scheme`, `host`, `domain`, `context`, `ip_literal`, `shortener`, `punycode` and `credential_keywords`. Each finding has `rule_id`, `severity`, `title`, `detail`, `remediation`, `mitre` (`id`, `name`) and `evidence`. For `examples/phishing.eml`, the five extracted URLs are:

```
http://198.51.100.23/login/verify.php?account=update
https://www.microsoft.com/account
https://bit.ly/3xYzAbC
https://xn--mcrosoft-5za.com/secure
http://198.51.100.23/login/verify.php
```

Use `-o report.json` to write the report to a file instead of stdout.

### Rules command

```
$ python -m mailprobe rules
mailprobe 1.0.0: 18 detection rules

PHISH-001 [high] SPF failure
  MITRE ATT&CK: T1566 Phishing
  SPF verification reports fail or softfail for the sending host.
  Fix: Publish or fix the SPF record for the sending domain and reject SPF failures at the gateway.

PHISH-002 [high] DKIM failure
  MITRE ATT&CK: T1566 Phishing
  DKIM verification reports fail or permerror for at least one signature.
  Fix: Rotate the DKIM key, check the DNS record for the selector and re-sign the message before sending.
...
```

The command prints all 18 rules with severity, MITRE mapping, description and fix.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Analysis completed, no finding at or above `--min-severity` (default `medium`) |
| `1` | Analysis completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing file, directory path, empty message, unknown format) |

### Risk score

The risk score is a deterministic sum of finding weights: critical 35, high 20, medium 10, low 5, capped at 100. It is not a probability. Risk levels: `0` none, `1-19` low, `20-44` medium, `45-69` high, `70-100` critical.

## Rules

| ID | Severity | Detects | MITRE ATT&CK |
| --- | --- | --- | --- |
| PHISH-001 | high | SPF result `fail` or `softfail` in `Authentication-Results` or `Received-SPF` | T1566 Phishing |
| PHISH-002 | high | DKIM result `fail` or `permerror` | T1566 Phishing |
| PHISH-003 | high | DMARC result `fail` | T1566 Phishing |
| PHISH-004 | low | No SPF, DKIM or DMARC verification results in the headers | T1566 Phishing |
| PHISH-005 | low | `DKIM-Signature` header present but no verified DKIM result (`pass`, `fail`, `permerror` or `temperror`) | T1566 Phishing |
| PHISH-006 | high | Return-Path or Sender domain differs from the From domain (registrable domains compared) | T1656 Impersonation |
| PHISH-007 | medium | Reply-To domain differs from the From domain | T1656 Impersonation |
| PHISH-008 | medium | From display name contains an email address that differs from the From address | T1656 Impersonation |
| PHISH-009 | high | Punycode (`xn--`) label in a From, Reply-To, Sender, Return-Path or URL domain | T1583.001 Acquire Infrastructure: Domains |
| PHISH-010 | high | Domain resembles one of 25 well-known brand domains (edit distance 1, same label with another suffix, or brand label plus a lure word) | T1583.001 Acquire Infrastructure: Domains |
| PHISH-011 | high | URL host is an IPv4 or IPv6 address literal | T1566.002 Spearphishing Link |
| PHISH-012 | low | URL host is one of 24 known link shorteners | T1566.002 Spearphishing Link |
| PHISH-013 | medium | URL path or query contains credential keywords such as `login`, `verify`, `account`, `update` or `password` (27 keywords) | T1566.002 Spearphishing Link |
| PHISH-014 | medium | HTML link text names a different registrable domain than the href target | T1566.002 Spearphishing Link |
| PHISH-015 | medium | Subject contains urgent, credential, payment or account-threat wording (27 phrases) | T1566 Phishing |
| PHISH-016 | medium | HTML body contains a `<form>` | T1566.002 Spearphishing Link |
| PHISH-017 | low | Received chain has an external hop after an internal hop | T1566 Phishing |
| PHISH-018 | high | Attachment file name uses one of 31 dangerous extensions (for example `exe`, `scr`, `js`, `ps1`, `html`, `docm`, `lnk`, `iso`) | T1566.001 Spearphishing Attachment |

Every finding carries the rule ID, severity, title, plain detail, evidence dictionary, MITRE ATT&CK technique and a concrete fix. Each rule fires at most once per message. Findings are sorted by severity (critical, high, medium, low), then rule ID. URLs and domains in details and evidence are defanged.

## Project layout

```
mailprobe/
  __init__.py    version
  __main__.py    python -m mailprobe entry point
  models.py      Rule, Address, UrlInfo, ParsedEmail, Finding, AnalysisResult, risk weights
  auth.py        Authentication-Results, Received-SPF and DKIM-Signature parsers
  parser.py      MIME parser, header decoding, Received chain, body parts, attachments
  urls.py        URL extraction, defanging, registrable domains, shorteners, lookalike check
  htmlscan.py    HTML form scanner and deceptive anchor detector
  rules.py       18 rule definitions, checks and evaluation
  engine.py      file loading and analysis
  formats.py     text and JSON renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (234 tests)
examples/        clean.eml, spoof.eml, phishing.eml
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 234 tests and covers header decoding and folding, authentication result parsing, DKIM signature tags, Received hop classification and suspicious ordering, MIME text/HTML/attachment parsing, URL extraction and defanging, domain and lookalike helpers, HTML forms and anchor mismatches, every rule's positive and negative case, the three bundled examples, risk scoring, both report formats and the CLI exit codes. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Header heuristics only: MailProbe does not verify SPF, DKIM or DMARC signatures and makes no DNS or network calls.
- The lookalike check uses a fixed list of 25 brand domains with a simple edit-distance and lure-word heuristic. It can miss domains that imitate other brands and can flag unrelated names that contain a brand label plus a lure word.
- Registrable domains use a small built-in list of two-part suffixes (for example `co.uk`, `com.au`), not the full Public Suffix List.
- Attachment checks use the file name extension only. Attachments are not unpacked or scanned, and archives are not inspected.
- Only `text/plain` and `text/html` body parts are scanned for URLs. The HTML scanner is tolerant but is not a browser engine.
- Received hop classification is heuristic: RFC 1918, loopback, link-local, CGNAT and unique-local IP ranges count as internal, and IP addresses in headers can be forged.
- PHISH-016 fires on any HTML form, including harmless ones. PHISH-014 needs link text that shows a URL or domain.
- The risk score is a fixed sum of rule weights, not a calibrated probability.
- MailProbe is a triage helper, not a mail gateway or a replacement for a full email security stack.

## License

MIT. See [LICENSE](LICENSE).
