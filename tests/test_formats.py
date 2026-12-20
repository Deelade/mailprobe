"""Tests for the text and JSON renderers."""

import json
import unittest
from pathlib import Path

from mailprobe import __version__
from mailprobe.engine import analyze_file
from mailprobe.formats import (
    FORMATS,
    build_report,
    format_rules_text,
    render,
    render_json,
    render_text,
)
from mailprobe.rules import RULES
from support import analyze_headers

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
ALL_RULE_IDS = [f"PHISH-{number:03d}" for number in range(1, 19)]


class TextFormatTests(unittest.TestCase):
    def test_clean_report(self):
        result = analyze_file(EXAMPLES / "clean.eml")
        text = render_text(result)
        self.assertTrue(text.startswith(f"mailprobe {__version__}: "))
        self.assertIn("From: Alice Rivera <alice@example.org>", text)
        self.assertIn("Subject: Quarterly report and next week's review", text)
        self.assertIn("Risk: 0/100 (none)", text)
        self.assertIn("Authentication: spf=pass dkim=pass dmarc=pass", text)
        self.assertIn("Received hops: 2 (internal 0, external 2, unknown 0, suspicious 0)", text)
        self.assertIn("URLs: 1, attachments: 0, forms: 0", text)
        self.assertIn("Findings: 0 (critical 0, high 0, medium 0, low 0)", text)
        self.assertTrue(text.endswith("No findings.\n"))

    def test_spoof_header_lines(self):
        result = analyze_file(EXAMPLES / "spoof.eml")
        text = render_text(result)
        self.assertIn("From: PayPal Billing <billing@paypa1.com>", text)
        self.assertIn("Subject: Urgent: verify your account today", text)
        self.assertIn("Risk: 100/100 (critical)", text)
        self.assertIn("Authentication: spf=fail dkim=none dmarc=fail", text)
        self.assertIn("Received hops: 3 (internal 1, external 2, unknown 0, suspicious 0)", text)
        self.assertIn("Findings: 6 (critical 0, high 4, medium 2, low 0)", text)
        self.assertIn("[HIGH] PHISH-001 SPF failure", text)
        self.assertIn("  Detail: SPF verification reports fail for the sending host.", text)
        self.assertIn("  MITRE ATT&CK: T1566 Phishing", text)
        self.assertIn('  Evidence: {"spf_results": ["fail"]}', text)
        self.assertIn(
            "  Fix: Publish or fix the SPF record for the sending domain and reject SPF failures at the gateway.",
            text,
        )

    def test_phishing_finding_blocks_by_severity(self):
        text = render_text(analyze_file(EXAMPLES / "phishing.eml"))
        lines = text.splitlines()
        self.assertEqual(sum(1 for line in lines if line.startswith("[HIGH] ")), 4)
        self.assertEqual(sum(1 for line in lines if line.startswith("[MEDIUM] ")), 5)
        self.assertEqual(sum(1 for line in lines if line.startswith("[LOW] ")), 1)
        self.assertEqual(sum(1 for line in lines if line.startswith("[CRITICAL] ")), 0)
        evidence_lines = [line for line in lines if line.startswith("  Evidence: ")]
        self.assertEqual(len(evidence_lines), 10)
        for line in evidence_lines:
            payload = json.loads(line[len("  Evidence: "):])
            self.assertIsInstance(payload, dict)

    def test_missing_from_and_subject_labels(self):
        result = analyze_headers("Return-Path: <a@example.org>")
        text = render_text(result)
        self.assertIn("From: (none)", text)
        self.assertIn("Subject: (none)", text)
        self.assertIn("Authentication: spf=none dkim=none dmarc=none", text)
        self.assertIn("[LOW] PHISH-004 No authentication results", text)

    def test_multiple_from_addresses_are_listed(self):
        result = analyze_headers(
            "From: Alice <alice@example.org>, Bob <bob@example.net>",
            "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass",
            body="ok",
        )
        text = render_text(result)
        self.assertIn("From: Alice <alice@example.org>, Bob <bob@example.net>", text)


class JsonFormatTests(unittest.TestCase):
    def test_json_report_structure(self):
        result = analyze_file(EXAMPLES / "phishing.eml")
        payload = json.loads(render_json(result))
        self.assertEqual(payload["tool"], "mailprobe")
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["risk"], {"score": 100, "level": "critical"})
        self.assertEqual(payload["summary"], {"total": 10, "critical": 0, "high": 4, "medium": 5, "low": 1})
        self.assertEqual(len(payload["findings"]), 10)
        self.assertEqual(len(payload["urls"]), 5)
        self.assertEqual(len(payload["attachments"]), 1)
        self.assertEqual(len(payload["forms"]), 1)
        self.assertEqual(len(payload["anchor_mismatches"]), 1)
        self.assertEqual(len(payload["received"]["chain"]), 2)
        self.assertEqual(payload["from"][0]["address"], "no-reply@microsoft-verify.com")
        self.assertEqual(payload["reply_to"][0]["address"], "helpdesk@outlook-verify.net")
        self.assertEqual(payload["return_path"], "no-reply@microsoft-verify.com")

    def test_finding_dict_fields(self):
        payload = json.loads(render_json(analyze_file(EXAMPLES / "spoof.eml")))
        for finding in payload["findings"]:
            self.assertEqual(
                set(finding),
                {"rule_id", "severity", "title", "detail", "remediation", "mitre", "evidence"},
            )
            self.assertEqual(set(finding["mitre"]), {"id", "name"})
            self.assertRegex(finding["mitre"]["id"], r"^T\d{4}(\.\d{3})?$")
        ids = [finding["rule_id"] for finding in payload["findings"]]
        self.assertEqual(ids, ["PHISH-001", "PHISH-003", "PHISH-006", "PHISH-010", "PHISH-007", "PHISH-015"])

    def test_clean_json_report(self):
        payload = json.loads(render_json(analyze_file(EXAMPLES / "clean.eml")))
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(payload["risk"], {"score": 0, "level": "none"})

    def test_authentication_and_received_sections(self):
        payload = json.loads(render_json(analyze_file(EXAMPLES / "spoof.eml")))
        self.assertEqual(
            payload["authentication"],
            {
                "spf": ["fail"],
                "dkim": ["none"],
                "dmarc": ["fail"],
                "authentication_results_headers": 1,
                "received_spf": [],
            },
        )
        self.assertEqual(
            {key: payload["received"][key] for key in ("hops", "internal", "external", "unknown", "suspicious")},
            {"hops": 3, "internal": 1, "external": 2, "unknown": 0, "suspicious": 0},
        )
        self.assertEqual(payload["received"]["chain"][0]["scope"], "internal")
        self.assertEqual(payload["received"]["chain"][0]["ip"], "10.20.30.40")

    def test_url_dict_fields(self):
        payload = json.loads(render_json(analyze_file(EXAMPLES / "phishing.eml")))
        first = payload["urls"][0]
        self.assertEqual(
            set(first),
            {
                "url", "defanged", "scheme", "host", "domain", "context",
                "ip_literal", "shortener", "punycode", "credential_keywords",
            },
        )
        self.assertTrue(first["ip_literal"])
        self.assertEqual(first["host"], "198.51.100.23")
        self.assertEqual(first["defanged"], "hxxp://198[.]51[.]100[.]23/login/verify.php?account=update")

    def test_attachment_and_form_dicts(self):
        payload = json.loads(render_json(analyze_file(EXAMPLES / "phishing.eml")))
        self.assertEqual(
            payload["attachments"],
            [{"filename": "Invoice_2026.html", "content_type": "text/html", "dangerous": True}],
        )
        form = payload["forms"][0]
        self.assertEqual(form["host"], "198.51.100.23")
        self.assertTrue(form["has_password_input"])
        self.assertEqual(form["action"], "http://198.51.100.23/login/verify.php")
        self.assertEqual(
            form["defanged_action"], "hxxp://198[.]51[.]100[.]23/login/verify.php"
        )
        self.assertEqual(
            payload["anchor_mismatches"][0]["defanged_href"],
            "hxxp://198[.]51[.]100[.]23/login/verify.php?account=update",
        )

    def test_render_dispatch_and_unknown_format(self):
        result = analyze_file(EXAMPLES / "clean.eml")
        self.assertEqual(FORMATS, ("text", "json"))
        self.assertEqual(render(result, "text"), render_text(result))
        self.assertEqual(render(result, "json"), render_json(result))
        with self.assertRaises(ValueError):
            render(result, "xml")

    def test_analyze_headers_without_from(self):
        result = analyze_headers("Authentication-Results: mx.example; spf=pass")
        report = build_report(result)
        self.assertEqual(report["from"], [])
        self.assertEqual(report["subject"], "")
        self.assertEqual(report["risk"], {"score": 0, "level": "none"})
        self.assertEqual(report["findings"], [])

    def test_json_ends_with_newline(self):
        result = analyze_file(EXAMPLES / "clean.eml")
        self.assertTrue(render_json(result).endswith("}\n"))
        self.assertTrue(render_text(result).endswith("\n"))


class RulesTextTests(unittest.TestCase):
    def test_rules_header_and_count(self):
        text = format_rules_text()
        self.assertTrue(text.startswith(f"mailprobe {__version__}: {len(RULES)} detection rules"))
        self.assertIn("18 detection rules", text)
        self.assertTrue(text.endswith("\n"))

    def test_every_rule_appears_once(self):
        text = format_rules_text()
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertEqual(text.count(rule.id), 1)
        for rule_id in ALL_RULE_IDS:
            self.assertIn(rule_id, text)

    def test_rule_block_lines(self):
        text = format_rules_text()
        self.assertIn("PHISH-012 [low] URL shortener", text)
        self.assertIn("PHISH-018 [high] Dangerous attachment", text)
        self.assertIn("  MITRE ATT&CK: T1566.001 Spearphishing Attachment", text)
        self.assertIn("  Fix: Expand the link in a sandbox before you open it.", text)


if __name__ == "__main__":
    unittest.main()
