"""Tests for the detection rule catalog and every rule."""

import unittest
from pathlib import Path

from mailprobe.engine import analyze_file
from mailprobe.models import (
    SEVERITIES,
    SEVERITY_WEIGHT,
    RISK_CAP,
    AnalysisResult,
    Finding,
)
from mailprobe.parser import parse_email
from mailprobe.rules import CHECKS, RULES, RULES_BY_ID
from support import analyze_headers, build, finding_map, rule_ids

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
PASS_AUTH = "Authentication-Results: mx.example; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org"
ALL_RULE_IDS = [f"PHISH-{number:03d}" for number in range(1, 19)]


class CatalogTests(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(RULES), 18)

    def test_ids_are_unique_and_match_checks(self):
        ids = [rule.id for rule in RULES]
        self.assertEqual(len(set(ids)), len(ids))
        self.assertEqual(set(ids), set(CHECKS))
        self.assertEqual(set(ids), set(RULES_BY_ID))

    def test_ids_follow_numbering(self):
        self.assertEqual([rule.id for rule in RULES], ALL_RULE_IDS)

    def test_rule_metadata_is_complete(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.severity, SEVERITIES)
                self.assertTrue(rule.title)
                self.assertTrue(rule.description.endswith("."))
                self.assertTrue(rule.remediation.endswith("."))
                self.assertRegex(rule.mitre, r"^T\d{4}(\.\d{3})?$")
                self.assertTrue(rule.mitre_title)
                self.assertIsInstance(rule.tags, tuple)

    def test_expected_mitre_mappings(self):
        expected = {
            "PHISH-001": "T1566",
            "PHISH-003": "T1566",
            "PHISH-006": "T1656",
            "PHISH-007": "T1656",
            "PHISH-008": "T1656",
            "PHISH-009": "T1583.001",
            "PHISH-010": "T1583.001",
            "PHISH-011": "T1566.002",
            "PHISH-018": "T1566.001",
        }
        for rule_id, technique in expected.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(RULES_BY_ID[rule_id].mitre, technique)

    def test_severity_mix(self):
        severities = {rule.severity for rule in RULES}
        self.assertEqual(severities, {"high", "medium", "low"})


class SpfAndDkimRulesTests(unittest.TestCase):
    def test_spf_fail(self):
        result = analyze_headers(
            "From: a@example.org",
            "Authentication-Results: mx.example; spf=fail smtp.mailfrom=example.org",
            body="x",
        )
        self.assertEqual(rule_ids(result), ["PHISH-001"])
        self.assertEqual(result.findings[0].evidence, {"spf_results": ["fail"]})

    def test_spf_softfail(self):
        result = analyze_headers(
            "From: a@example.org",
            "Authentication-Results: mx.example; spf=softfail smtp.mailfrom=example.org",
            body="x",
        )
        self.assertIn("PHISH-001", rule_ids(result))
        self.assertIn("softfail", result.findings[0].detail)

    def test_received_spf_fail(self):
        result = analyze_headers(
            "From: a@example.org",
            "Received-SPF: fail (mx.example: domain does not designate 198.51.100.41)",
            body="x",
        )
        self.assertIn("PHISH-001", rule_ids(result))

    def test_spf_pass_and_neutral_do_not_fire(self):
        for status in ("pass", "neutral", "none", "temperror"):
            with self.subTest(status=status):
                result = analyze_headers(
                    "From: a@example.org",
                    f"Authentication-Results: mx.example; spf={status} smtp.mailfrom=example.org",
                    body="x",
                )
                self.assertNotIn("PHISH-001", rule_ids(result))

    def test_dkim_fail_and_permerror(self):
        for status in ("fail", "permerror"):
            with self.subTest(status=status):
                result = analyze_headers(
                    "From: a@example.org",
                    f"Authentication-Results: mx.example; dkim={status} header.d=example.org",
                    body="x",
                )
                self.assertEqual(rule_ids(result), ["PHISH-002"])
                self.assertEqual(result.findings[0].evidence, {"dkim_results": [status]})

    def test_dkim_pass_none_neutral_do_not_fire(self):
        for status in ("pass", "none", "neutral", "temperror"):
            with self.subTest(status=status):
                result = analyze_headers(
                    "From: a@example.org",
                    f"Authentication-Results: mx.example; dkim={status} header.d=example.org",
                    body="x",
                )
                self.assertNotIn("PHISH-002", rule_ids(result))

    def test_dmarc_fail(self):
        result = analyze_headers(
            "From: a@example.org",
            "Authentication-Results: mx.example; dmarc=fail header.from=example.org",
            body="x",
        )
        self.assertEqual(rule_ids(result), ["PHISH-003"])
        self.assertEqual(result.findings[0].evidence, {"dmarc_results": ["fail"]})

    def test_dmarc_other_statuses_do_not_fire(self):
        for status in ("pass", "none", "temperror"):
            with self.subTest(status=status):
                result = analyze_headers(
                    "From: a@example.org",
                    f"Authentication-Results: mx.example; dmarc={status} header.from=example.org",
                    body="x",
                )
                self.assertNotIn("PHISH-003", rule_ids(result))


class AuthenticationPresenceRulesTests(unittest.TestCase):
    def test_no_authentication_results(self):
        result = analyze_headers("From: a@example.org", "Subject: Hello", body="x")
        self.assertEqual(rule_ids(result), ["PHISH-004"])
        self.assertEqual(result.risk_score(), 5)
        self.assertEqual(result.risk_level(), "low")
        self.assertEqual(
            result.findings[0].evidence,
            {"authentication_results_headers": 0, "received_spf_headers": 0},
        )

    def test_any_result_suppresses_no_auth_results(self):
        for header in (
            "Authentication-Results: mx.example; spf=pass",
            "Received-SPF: pass (mx.example: ok)",
        ):
            with self.subTest(header=header):
                result = analyze_headers("From: a@example.org", header, body="x")
                self.assertNotIn("PHISH-004", rule_ids(result))

    def test_dkim_signature_without_result(self):
        result = analyze_headers(
            "From: a@example.org",
            "DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=mail2026; b=abc",
            body="x",
        )
        self.assertEqual(rule_ids(result), ["PHISH-004", "PHISH-005"])
        finding = finding_map(result)["PHISH-005"]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.evidence["signatures"][0]["selector"], "mail2026")

    def test_dkim_signature_with_none_result_is_unverified(self):
        result = analyze_headers(
            "From: a@example.org",
            "Authentication-Results: mx.example; dkim=none header.d=none",
            "DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=mail2026; b=abc",
            body="x",
        )
        self.assertIn("PHISH-005", rule_ids(result))

    def test_dkim_signature_with_pass_fails_rule(self):
        result = analyze_headers(
            "From: a@example.org",
            "Authentication-Results: mx.example; dkim=pass header.d=example.org",
            "DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=mail2026; b=abc",
            body="x",
        )
        self.assertNotIn("PHISH-005", rule_ids(result))

    def test_no_signature_no_dkim_rule(self):
        result = analyze_headers("From: a@example.org", "Authentication-Results: mx.example; spf=pass", body="x")
        self.assertNotIn("PHISH-005", rule_ids(result))


class IdentityRulesTests(unittest.TestCase):
    def test_return_path_mismatch(self):
        result = analyze_headers(
            "From: billing@paypa1.com",
            "Return-Path: <bounce@mail-relay.net>",
            PASS_AUTH,
            body="x",
        )
        finding = finding_map(result)["PHISH-006"]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["mismatches"], [{"source": "Return-Path", "domain": "mail-relay.net"}])
        self.assertEqual(finding.evidence["from_domains"], ["paypa1.com"])

    def test_return_path_same_registrable_domain_is_fine(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Return-Path: <bounce@mail.example.org>",
            PASS_AUTH,
            body="x",
        )
        self.assertNotIn("PHISH-006", rule_ids(result))

    def test_sender_mismatch(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Sender: robot@mailer.example.net",
            PASS_AUTH,
            body="x",
        )
        finding = finding_map(result)["PHISH-006"]
        self.assertEqual(finding.evidence["mismatches"], [{"source": "Sender", "domain": "mailer.example.net"}])
        self.assertEqual(finding.evidence["sender_domains"], ["mailer.example.net"])

    def test_no_envelope_headers_no_mismatch(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="x")
        self.assertNotIn("PHISH-006", rule_ids(result))

    def test_bounce_return_path_is_ignored(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Return-Path: <>",
            PASS_AUTH,
            body="x",
        )
        self.assertNotIn("PHISH-006", rule_ids(result))

    def test_missing_from_skips_envelope_rule(self):
        result = analyze_headers("Return-Path: <bounce@mail-relay.net>", PASS_AUTH, body="x")
        self.assertNotIn("PHISH-006", rule_ids(result))

    def test_both_return_path_and_sender_mismatch(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Return-Path: <bounce@one.example>",
            "Sender: robot@two.example",
            PASS_AUTH,
            body="x",
        )
        finding = finding_map(result)["PHISH-006"]
        self.assertEqual(len(finding.evidence["mismatches"]), 2)

    def test_reply_to_mismatch(self):
        result = analyze_headers(
            "From: billing@paypa1.com",
            "Reply-To: support@paypal-secure.net",
            PASS_AUTH,
            body="x",
        )
        finding = finding_map(result)["PHISH-007"]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence["reply_to_domains"], ["paypal-secure.net"])

    def test_reply_to_same_registrable_domain_is_fine(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Reply-To: support@mail.example.org",
            PASS_AUTH,
            body="x",
        )
        self.assertNotIn("PHISH-007", rule_ids(result))

    def test_no_reply_to_no_rule(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="x")
        self.assertNotIn("PHISH-007", rule_ids(result))

    def test_display_name_email_mismatch(self):
        result = analyze_headers(
            'From: "paypal@secure.example" <billing@example.org>',
            PASS_AUTH,
            body="x",
        )
        finding = finding_map(result)["PHISH-008"]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.evidence["mismatches"],
            [{"display": "paypal@secure.example", "address": "billing@example.org", "claimed": "paypal@secure.example"}],
        )

    def test_display_name_matching_address_is_fine(self):
        result = analyze_headers(
            "From: alice@example.org <alice@example.org>",
            PASS_AUTH,
            body="x",
        )
        self.assertNotIn("PHISH-008", rule_ids(result))

    def test_display_name_without_email_is_fine(self):
        result = analyze_headers("From: Alice Rivera <alice@example.org>", PASS_AUTH, body="x")
        self.assertNotIn("PHISH-008", rule_ids(result))


class DomainRulesTests(unittest.TestCase):
    def test_punycode_in_url(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            body="Open https://xn--mcrosoft-5za.com/secure now",
        )
        finding = finding_map(result)["PHISH-009"]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["domains"], ["xn--mcrosoft-5za.com"])
        self.assertIn("xn--mcrosoft-5za[.]com", finding.detail)

    def test_punycode_in_from_domain(self):
        result = analyze_headers(
            "From: alice@mail.xn--bcher-kva.example",
            "Authentication-Results: mx.example; spf=pass",
            body="x",
        )
        self.assertEqual(finding_map(result)["PHISH-009"].evidence["domains"], ["mail.xn--bcher-kva.example"])

    def test_punycode_in_reply_to(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Reply-To: help@xn--paypa-9za.com",
            "Authentication-Results: mx.example; spf=pass",
            body="x",
        )
        self.assertEqual(finding_map(result)["PHISH-009"].evidence["domains"], ["xn--paypa-9za.com"])

    def test_no_punycode(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="https://example.org/x")
        self.assertNotIn("PHISH-009", rule_ids(result))

    def test_lookalike_from_domain(self):
        result = analyze_headers("From: billing@paypa1.com", PASS_AUTH, body="x")
        self.assertEqual(rule_ids(result), ["PHISH-010"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["matches"], [{"domain": "paypa1.com", "brand": "paypal.com"}])

    def test_lookalike_and_punycode_can_both_fire(self):
        result = analyze_headers("From: billing@paypa1.com", PASS_AUTH, body="Visit https://xn--mcrosoft-5za.com/secure")
        ids = rule_ids(result)
        self.assertIn("PHISH-009", ids)
        self.assertIn("PHISH-010", ids)

    def test_lookalike_in_url(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            body="Visit https://paypal-secure.net/login",
        )
        finding = finding_map(result)["PHISH-010"]
        self.assertIn({"domain": "paypal-secure.net", "brand": "paypal.com"}, finding.evidence["matches"])

    def test_real_brand_domain_is_not_lookalike(self):
        result = analyze_headers(
            "From: service@paypal.com",
            "Return-Path: <bounce@paypal.com>",
            PASS_AUTH,
            body="https://www.paypal.com/account",
        )
        self.assertNotIn("PHISH-010", rule_ids(result))


class UrlRulesTests(unittest.TestCase):
    def test_ip_literal_http_url(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            body="Login at http://198.51.100.23/portal",
        )
        finding = finding_map(result)["PHISH-011"]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.evidence["urls"], ["hxxp://198[.]51[.]100[.]23/portal"])

    def test_ip_literal_ipv6_url(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            body="Visit https://[2001:db8::1]/portal",
        )
        finding = finding_map(result)["PHISH-011"]
        self.assertEqual(finding.evidence["urls"], ["hxxps://[2001:db8::1]/portal"])

    def test_domain_url_is_not_ip_literal(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="https://example.org/portal")
        self.assertNotIn("PHISH-011", rule_ids(result))

    def test_shortener_url(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="See https://bit.ly/3xYzAbC")
        finding = finding_map(result)["PHISH-012"]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.evidence["urls"], ["hxxps://bit[.]ly/3xYzAbC"])

    def test_similar_host_is_not_shortener(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="See https://notbit.ly.example.org/abc")
        self.assertNotIn("PHISH-012", rule_ids(result))

    def test_credential_keywords_in_path_and_query(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            body="See https://example.org/account/login?next=verify",
        )
        finding = finding_map(result)["PHISH-013"]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.evidence["urls"],
            [{"url": "hxxps://example[.]org/account/login?next=verify", "keywords": ["account", "login", "verify"]}],
        )

    def test_plain_url_has_no_credential_keywords(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="See https://example.org/reports/q4-2026")
        self.assertNotIn("PHISH-013", rule_ids(result))

    def test_deceptive_anchor(self):
        raw = build(
            "From: alice@example.org",
            PASS_AUTH,
            'Content-Type: text/html; charset="utf-8"',
            body='<a href="http://198.51.100.23/login">https://www.microsoft.com/account</a>',
        )
        ids = rule_ids_from_raw(raw)
        self.assertIn("PHISH-014", ids)
        result = analyze_raw(raw)
        finding = finding_map(result)["PHISH-014"]
        self.assertEqual(finding.evidence["anchors"][0]["host"], "198.51.100.23")
        self.assertEqual(finding.evidence["anchors"][0]["claimed_host"], "www.microsoft.com")
        self.assertEqual(finding.evidence["anchors"][0]["href"], "hxxp://198[.]51[.]100[.]23/login")

    def test_honest_anchor_does_not_fire(self):
        raw = build(
            "From: alice@example.org",
            PASS_AUTH,
            'Content-Type: text/html; charset="utf-8"',
            body='<a href="https://login.microsoft.com/oauth">https://www.microsoft.com/account</a>',
        )
        self.assertNotIn("PHISH-014", rule_ids_from_raw(raw))


class SubjectAndHtmlRulesTests(unittest.TestCase):
    def test_urgent_subject_phrases(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Subject: Urgent: verify your account today",
            PASS_AUTH,
            body="x",
        )
        finding = finding_map(result)["PHISH-015"]
        self.assertEqual(finding.evidence["matches"], ["verify your account", "urgent"])
        self.assertEqual(finding.evidence["subject"], "Urgent: verify your account today")
        self.assertIn('"urgent"', finding.detail)

    def test_password_subject(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Subject: Your password will expire",
            PASS_AUTH,
            body="x",
        )
        self.assertIn("password", finding_map(result)["PHISH-015"].evidence["matches"])

    def test_word_boundary_keeps_urgently_clean(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Subject: Urgently needed report",
            PASS_AUTH,
            body="x",
        )
        self.assertNotIn("PHISH-015", rule_ids(result))

    def test_normal_subject(self):
        result = analyze_headers(
            "From: alice@example.org",
            "Subject: Quarterly report and next week's review",
            PASS_AUTH,
            body="x",
        )
        self.assertNotIn("PHISH-015", rule_ids(result))

    def test_empty_subject(self):
        result = analyze_headers("From: alice@example.org", PASS_AUTH, body="x")
        self.assertNotIn("PHISH-015", rule_ids(result))

    def test_html_form_with_password(self):
        raw = build(
            "From: alice@example.org",
            PASS_AUTH,
            'Content-Type: text/html; charset="utf-8"',
            body='<form action="http://198.51.100.23/login.php"><input type="password"></form>',
        )
        result = analyze_raw(raw)
        finding = finding_map(result)["PHISH-016"]
        self.assertEqual(finding.severity, "medium")
        self.assertIn("1 request a password", finding.detail)
        self.assertEqual(
            finding.evidence["forms"],
            [{"action": "hxxp://198[.]51[.]100[.]23/login.php", "host": "198.51.100.23", "has_password_input": True}],
        )

    def test_html_form_without_password(self):
        raw = build(
            "From: alice@example.org",
            PASS_AUTH,
            'Content-Type: text/html; charset="utf-8"',
            body='<form action="https://example.org/search"><input type="text"></form>',
        )
        finding = finding_map(analyze_raw(raw))["PHISH-016"]
        self.assertIn("0 request a password", finding.detail)
        self.assertFalse(finding.evidence["forms"][0]["has_password_input"])

    def test_html_without_form(self):
        raw = build(
            "From: alice@example.org",
            PASS_AUTH,
            'Content-Type: text/html; charset="utf-8"',
            body="<p>Hello <b>there</b></p>",
        )
        self.assertNotIn("PHISH-016", rule_ids_from_raw(raw))


class ReceivedAndAttachmentRulesTests(unittest.TestCase):
    def test_suspicious_received_chain(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            "Received: from relay.example.net (relay.example.net [203.0.113.5]) by mx.example.org; date",
            "Received: from workstation.local (workstation.local [10.0.0.5]) by relay.example.net; date",
            body="x",
        )
        finding = finding_map(result)["PHISH-017"]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.evidence["suspicious_positions"], [1])
        self.assertEqual(len(finding.evidence["hops"]), 2)

    def test_normal_received_chain_is_clean(self):
        result = analyze_headers(
            "From: alice@example.org",
            PASS_AUTH,
            "Received: from mx.example.org (mx.example.org [10.0.0.9]) by inbox.example.org; date",
            "Received: from sender.example.net (sender.example.net [203.0.113.5]) by mx.example.org; date",
            body="x",
        )
        self.assertNotIn("PHISH-017", rule_ids(result))

    def test_dangerous_attachment(self):
        raw = multipart_with_attachment("Invoice.pdf.exe")
        result = analyze_raw(raw)
        finding = finding_map(result)["PHISH-018"]
        self.assertEqual(finding.severity, "high")
        self.assertIn("Invoice.pdf.exe", finding.detail)
        self.assertEqual(finding.evidence["attachments"], [{"filename": "Invoice.pdf.exe", "extension": "exe"}])

    def test_safe_attachment_is_fine(self):
        raw = multipart_with_attachment("Report.pdf")
        self.assertNotIn("PHISH-018", rule_ids_from_raw(raw))


def analyze_raw(raw: bytes) -> AnalysisResult:
    from mailprobe.engine import analyze_bytes

    return analyze_bytes(raw, "raw.eml")


def rule_ids_from_raw(raw: bytes) -> list[str]:
    return rule_ids(analyze_raw(raw))


def multipart_with_attachment(filename: str) -> bytes:
    return build(
        "From: alice@example.org",
        PASS_AUTH,
        'Content-Type: multipart/mixed; boundary="b1"',
        body=(
            "--b1\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
            f"--b1\r\nContent-Type: application/octet-stream\r\n"
            f'Content-Disposition: attachment; filename="{filename}"\r\n'
            "Content-Transfer-Encoding: base64\r\n\r\nAAAA\r\n"
            "--b1--\r\n"
        ),
    )


class ExamplesTests(unittest.TestCase):
    def test_clean_example_has_no_findings(self):
        result = analyze_file(EXAMPLES / "clean.eml")
        self.assertEqual(result.findings, ())
        self.assertEqual(result.risk_score(), 0)
        self.assertEqual(result.risk_level(), "none")
        self.assertEqual(result.parsed.auth.spf, ("pass",))
        self.assertEqual(result.parsed.auth.dkim, ("pass",))
        self.assertEqual(result.parsed.auth.dmarc, ("pass",))
        self.assertEqual(result.parsed.received_summary()["hops"], 2)
        self.assertEqual(len(result.parsed.urls), 1)

    def test_spoof_example_findings(self):
        result = analyze_file(EXAMPLES / "spoof.eml")
        self.assertEqual(
            rule_ids(result),
            ["PHISH-001", "PHISH-003", "PHISH-006", "PHISH-010", "PHISH-007", "PHISH-015"],
        )
        self.assertEqual(result.summary(), {"total": 6, "critical": 0, "high": 4, "medium": 2, "low": 0})
        self.assertEqual(result.risk_score(), 100)
        self.assertEqual(result.risk_level(), "critical")
        self.assertEqual(result.parsed.auth.spf, ("fail",))
        self.assertEqual(result.parsed.auth.dkim, ("none",))
        self.assertEqual(result.parsed.auth.dmarc, ("fail",))
        self.assertEqual(
            result.parsed.received_summary(),
            {"hops": 3, "internal": 1, "external": 2, "unknown": 0, "suspicious": 0},
        )
        self.assertIn({"domain": "paypa1.com", "brand": "paypal.com"}, finding_map(result)["PHISH-010"].evidence["matches"])
        self.assertIn({"domain": "paypal-secure.net", "brand": "paypal.com"}, finding_map(result)["PHISH-010"].evidence["matches"])

    def test_phishing_example_findings(self):
        result = analyze_file(EXAMPLES / "phishing.eml")
        self.assertEqual(
            rule_ids(result),
            [
                "PHISH-009", "PHISH-010", "PHISH-011", "PHISH-018",
                "PHISH-007", "PHISH-013", "PHISH-014", "PHISH-015", "PHISH-016",
                "PHISH-012",
            ],
        )
        self.assertEqual(result.summary(), {"total": 10, "critical": 0, "high": 4, "medium": 5, "low": 1})
        self.assertEqual(result.risk_score(), 100)
        self.assertEqual(result.risk_level(), "critical")
        self.assertEqual(len(result.parsed.urls), 5)
        self.assertEqual(len(result.parsed.attachments), 1)
        self.assertEqual(len(result.parsed.forms), 1)
        self.assertEqual(len(result.parsed.anchor_mismatches), 1)
        self.assertEqual(result.parsed.received_summary()["internal"], 1)
        self.assertEqual(result.parsed.received_summary()["external"], 1)
        forms = finding_map(result)["PHISH-016"].evidence["forms"]
        self.assertTrue(forms[0]["has_password_input"])
        matches = finding_map(result)["PHISH-010"].evidence["matches"]
        self.assertIn({"domain": "microsoft-verify.com", "brand": "microsoft.com"}, matches)
        self.assertIn({"domain": "outlook-verify.net", "brand": "outlook.com"}, matches)
        self.assertEqual(
            finding_map(result)["PHISH-009"].evidence["domains"],
            ["xn--mcrosoft-5za.com"],
        )
        self.assertEqual(
            finding_map(result)["PHISH-018"].evidence["attachments"],
            [{"filename": "Invoice_2026.html", "extension": "html"}],
        )


class RiskScoringTests(unittest.TestCase):
    def _result_with(self, severities):
        findings = tuple(
            Finding(
                rule_id=f"PHISH-{index:03d}",
                severity=severity,
                title="t",
                detail="d",
                remediation="r",
                mitre="T1566",
                mitre_title="Phishing",
            )
            for index, severity in enumerate(severities, start=1)
        )
        parsed = parse_email(build("From: a@example.org", body="x"))
        return AnalysisResult(file="x.eml", parsed=parsed, findings=findings)

    def test_weights_are_defined_for_every_severity(self):
        self.assertEqual(set(SEVERITY_WEIGHT), set(SEVERITIES))
        self.assertEqual(SEVERITY_WEIGHT["critical"], 35)
        self.assertEqual(SEVERITY_WEIGHT["high"], 20)
        self.assertEqual(SEVERITY_WEIGHT["medium"], 10)
        self.assertEqual(SEVERITY_WEIGHT["low"], 5)
        self.assertEqual(RISK_CAP, 100)

    def test_empty_result_is_none(self):
        result = self._result_with([])
        self.assertEqual(result.risk_score(), 0)
        self.assertEqual(result.risk_level(), "none")

    def test_low_and_medium_bands(self):
        self.assertEqual(self._result_with(["low"]).risk_level(), "low")
        self.assertEqual(self._result_with(["medium", "low"]).risk_score(), 15)
        self.assertEqual(self._result_with(["medium", "low"]).risk_level(), "low")
        self.assertEqual(self._result_with(["medium", "medium"]).risk_score(), 20)
        self.assertEqual(self._result_with(["medium", "medium"]).risk_level(), "medium")

    def test_high_band(self):
        result = self._result_with(["high", "high", "low"])
        self.assertEqual(result.risk_score(), 45)
        self.assertEqual(result.risk_level(), "high")

    def test_critical_band_and_cap(self):
        result = self._result_with(["high", "high", "high"])
        self.assertEqual(result.risk_score(), 60)
        self.assertEqual(result.risk_level(), "high")
        capped = self._result_with(["high"] * 6)
        self.assertEqual(capped.risk_score(), 100)
        self.assertEqual(capped.risk_level(), "critical")

    def test_summary_counts(self):
        result = self._result_with(["high", "low", "high", "medium"])
        self.assertEqual(result.summary(), {"total": 4, "critical": 0, "high": 2, "medium": 1, "low": 1})


if __name__ == "__main__":
    unittest.main()
