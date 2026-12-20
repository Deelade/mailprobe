"""Tests for the raw email parser."""

import unittest

from mailprobe.models import Address, MailProbeError
from mailprobe.parser import is_dangerous_filename, parse_email
from support import build, parse_headers


class HeaderTests(unittest.TestCase):
    def test_basic_headers(self):
        parsed = parse_headers(
            "From: Alice Rivera <alice@example.org>",
            "To: bob@example.net",
            "Subject: Hello there",
            "Return-Path: <bounce@example.org>",
            "Reply-To: Bob <bob@example.net>",
            "Sender: assistant@example.org",
            body="Hi",
        )
        self.assertEqual(parsed.subject, "Hello there")
        self.assertEqual(parsed.from_addresses, (Address("Alice Rivera", "alice@example.org", "example.org"),))
        self.assertEqual(parsed.primary_from.address, "alice@example.org")
        self.assertEqual(parsed.return_path, "bounce@example.org")
        self.assertEqual(parsed.return_path_domain, "example.org")
        self.assertEqual(parsed.reply_to[0].address, "bob@example.net")
        self.assertEqual(parsed.reply_to[0].display, "Bob")
        self.assertEqual(parsed.sender[0].address, "assistant@example.org")

    def test_encoded_subject_and_display_name_are_decoded(self):
        parsed = parse_headers(
            "From: =?utf-8?q?PayPal_Support?= <support@example.org>",
            "Subject: =?utf-8?q?Urgent:_verify_your_account?=",
            body="x",
        )
        self.assertEqual(parsed.subject, "Urgent: verify your account")
        self.assertEqual(parsed.primary_from.display, "PayPal Support")

    def test_folded_headers_are_unfolded(self):
        parsed = parse_headers(
            "From: Alice <alice@example.org>",
            "Subject: first line\r\n second line\r\n\tthird line",
            "Authentication-Results: mx.example;\r\n spf=pass smtp.mailfrom=example.org",
            body="x",
        )
        self.assertEqual(parsed.subject, "first line second line third line")
        self.assertEqual(parsed.auth.spf, ("pass",))

    def test_multiple_from_addresses_keep_order(self):
        parsed = parse_headers(
            "From: Alice <alice@example.org>, Bob <bob@example.net>",
            "Subject: hi",
            body="x",
        )
        self.assertEqual([a.address for a in parsed.from_addresses], ["alice@example.org", "bob@example.net"])
        self.assertEqual(parsed.from_domains(), ("example.org", "example.net"))

    def test_quoted_display_name_with_comma(self):
        parsed = parse_headers(
            'From: "Rivera, Alice" <alice@example.org>',
            "Subject: hi",
            body="x",
        )
        self.assertEqual(parsed.primary_from.display, "Rivera, Alice")
        self.assertEqual(parsed.primary_from.address, "alice@example.org")

    def test_missing_from_has_no_primary_address(self):
        parsed = parse_headers("Subject: only a subject", body="x")
        self.assertIsNone(parsed.primary_from)
        self.assertEqual(parsed.from_domains(), ())
        self.assertEqual(parsed.from_addresses, ())

    def test_missing_subject_is_empty(self):
        parsed = parse_headers("From: a@example.org", body="x")
        self.assertEqual(parsed.subject, "")

    def test_return_path_empty_bounce(self):
        parsed = parse_headers("From: a@example.org", "Return-Path: <>", body="x")
        self.assertEqual(parsed.return_path, "")
        self.assertEqual(parsed.return_path_domain, "")

    def test_return_path_without_angle_brackets_and_mixed_case(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Return-Path: Bounce@Mail.Example.ORG",
            body="x",
        )
        self.assertEqual(parsed.return_path, "bounce@mail.example.org")
        self.assertEqual(parsed.return_path_domain, "mail.example.org")

    def test_sender_domains(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Sender: robot@mailer.example.net",
            body="x",
        )
        self.assertEqual(parsed.sender_domains(), ("mailer.example.net",))

    def test_empty_message_raises(self):
        with self.assertRaises(MailProbeError):
            parse_email(b"")

    def test_whitespace_message_raises(self):
        with self.assertRaises(MailProbeError):
            parse_email(b"   \r\n  ")

    def test_plain_text_without_headers_does_not_crash(self):
        parsed = parse_email(b"just some text without headers")
        self.assertEqual(parsed.from_addresses, ())
        self.assertEqual(parsed.subject, "")


class DkimSignatureTests(unittest.TestCase):
    def test_signature_tags_are_parsed(self):
        parsed = parse_headers(
            "From: a@example.org",
            "DKIM-Signature: v=1; a=RSA-SHA256; c=relaxed/relaxed; d=Example.ORG;\r\n s=mail2026; t=1797585161; bh=abc=; b=def",
            body="x",
        )
        self.assertEqual(len(parsed.dkim_signatures), 1)
        signature = parsed.dkim_signatures[0]
        self.assertEqual(signature.domain, "example.org")
        self.assertEqual(signature.selector, "mail2026")
        self.assertEqual(signature.algorithm, "rsa-sha256")

    def test_multiple_signatures(self):
        parsed = parse_headers(
            "From: a@example.org",
            "DKIM-Signature: v=1; d=first.example; s=s1; a=rsa-sha256; b=x",
            "DKIM-Signature: v=1; d=second.example; s=s2; a=ed25519-sha256; b=y",
            body="x",
        )
        self.assertEqual([s.domain for s in parsed.dkim_signatures], ["first.example", "second.example"])
        self.assertEqual(parsed.dkim_signatures[1].algorithm, "ed25519-sha256")

    def test_signature_with_quoted_and_missing_tags(self):
        parsed = parse_headers(
            "From: a@example.org",
            'DKIM-Signature: v=1; d="quoted.example"; s=; b=zzz',
            body="x",
        )
        signature = parsed.dkim_signatures[0]
        self.assertEqual(signature.domain, "quoted.example")
        self.assertEqual(signature.selector, "")
        self.assertEqual(signature.algorithm, "")

    def test_no_signatures(self):
        parsed = parse_headers("From: a@example.org", body="x")
        self.assertEqual(parsed.dkim_signatures, ())


class ReceivedTests(unittest.TestCase):
    def test_hops_are_counted_and_classified(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Received: from mx.company.example (mx.company.example [10.20.30.40]) by mail.company.example; Sat, 19 Dec 2026 22:41:09 +0000",
            "Received: from mail-relay.net (mail-relay.net [198.51.100.41]) by mx.company.example; Sat, 19 Dec 2026 22:41:08 +0000",
            "Received: from smtp.mail-relay.net (smtp.mail-relay.net [203.0.113.77]) by mail-relay.net; Sat, 19 Dec 2026 22:41:07 +0000",
            body="x",
        )
        self.assertEqual([hop.position for hop in parsed.received], [1, 2, 3])
        self.assertEqual([hop.scope for hop in parsed.received], ["internal", "external", "external"])
        self.assertEqual(parsed.received[0].ip, "10.20.30.40")
        self.assertEqual(parsed.received[0].by_host, "mail.company.example")
        self.assertEqual(parsed.received[2].from_host, "smtp.mail-relay.net")
        self.assertFalse(any(hop.suspicious for hop in parsed.received))
        self.assertEqual(
            parsed.received_summary(),
            {"hops": 3, "internal": 1, "external": 2, "unknown": 0, "suspicious": 0},
        )

    def test_external_hop_after_internal_hop_is_suspicious(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Received: from relay.example.net (relay.example.net [203.0.113.5]) by mx.example.org; Sat, 19 Dec 2026 22:41:09 +0000",
            "Received: from workstation.local (workstation.local [10.0.0.5]) by relay.example.net; Sat, 19 Dec 2026 22:41:08 +0000",
            body="x",
        )
        self.assertTrue(parsed.received[0].suspicious)
        self.assertFalse(parsed.received[1].suspicious)
        self.assertEqual(parsed.received_summary()["suspicious"], 1)

    def test_normal_chain_is_not_suspicious(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Received: from mx.example.org (mx.example.org [10.0.0.9]) by inbox.example.org; Sat, 19 Dec 2026 22:41:09 +0000",
            "Received: from sender.example.net (sender.example.net [203.0.113.5]) by mx.example.org; Sat, 19 Dec 2026 22:41:08 +0000",
            body="x",
        )
        self.assertFalse(any(hop.suspicious for hop in parsed.received))

    def test_unknown_hop_and_localhost(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Received: from mail.example.org by mx.example.org with local (Exim 4.96)",
            "Received: from localhost by mail.example.org with esmtp",
            body="x",
        )
        self.assertEqual([hop.scope for hop in parsed.received], ["unknown", "internal"])

    def test_ipv6_hop_is_external(self):
        parsed = parse_headers(
            "From: a@example.org",
            "Received: from [IPv6:2001:db8::1] by mx.example.org; Sat, 19 Dec 2026 22:41:08 +0000",
            body="x",
        )
        self.assertEqual(parsed.received[0].ip, "2001:db8::1")
        self.assertEqual(parsed.received[0].scope, "external")

    def test_private_and_special_ranges(self):
        cases = {
            "10.1.2.3": "internal",
            "172.16.0.1": "internal",
            "172.31.255.254": "internal",
            "192.168.1.10": "internal",
            "127.0.0.1": "internal",
            "169.254.10.10": "internal",
            "100.64.0.1": "internal",
            "172.32.0.1": "external",
            "198.51.100.23": "external",
            "8.8.8.8": "external",
        }
        for ip, expected in cases.items():
            with self.subTest(ip=ip):
                parsed = parse_headers(
                    "From: a@example.org",
                    f"Received: from host.example (host.example [{ip}]) by mx.example; date",
                    body="x",
                )
                self.assertEqual(parsed.received[0].scope, expected)

    def test_no_received_headers(self):
        parsed = parse_headers("From: a@example.org", body="x")
        self.assertEqual(parsed.received, ())
        self.assertEqual(
            parsed.received_summary(),
            {"hops": 0, "internal": 0, "external": 0, "unknown": 0, "suspicious": 0},
        )


class BodyTests(unittest.TestCase):
    def test_plain_body_urls(self):
        parsed = parse_headers(
            "From: a@example.org",
            "MIME-Version: 1.0",
            'Content-Type: text/plain; charset="utf-8"',
            body="See https://example.org/reports/q4 and http://example.net/x.",
        )
        self.assertEqual([u.url for u in parsed.urls], ["https://example.org/reports/q4", "http://example.net/x"])
        self.assertEqual({u.context for u in parsed.urls}, {"text"})

    def test_multipart_alternative_urls_and_contexts(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: multipart/alternative; boundary="b1"',
            body=(
                "--b1\r\nContent-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
                "Plain https://example.org/plain\r\n"
                "--b1\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n"
                "<p><a href=\"https://example.org/html\">link</a></p>\r\n"
                "--b1--\r\n"
            ),
        )
        parsed = parse_email(raw)
        contexts = {u.url: u.context for u in parsed.urls}
        self.assertEqual(contexts, {"https://example.org/plain": "text", "https://example.org/html": "html"})

    def test_same_url_in_text_and_html_is_reported_once(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: multipart/alternative; boundary="b1"',
            body=(
                "--b1\r\nContent-Type: text/plain\r\n\r\n"
                "Visit https://example.org/page\r\n"
                "--b1\r\nContent-Type: text/html\r\n\r\n"
                "<a href=\"https://example.org/page\">page</a>\r\n"
                "--b1--\r\n"
            ),
        )
        parsed = parse_email(raw)
        self.assertEqual(len(parsed.urls), 1)
        self.assertEqual(parsed.urls[0].context, "text")

    def test_html_entities_in_href_are_decoded(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: text/html; charset="utf-8"',
            body='<a href="https://example.org/page?a=1&amp;b=2">x</a>',
        )
        parsed = parse_email(raw)
        self.assertEqual(parsed.urls[0].url, "https://example.org/page?a=1&b=2")

    def test_base64_body_is_decoded(self):
        raw = build(
            "From: a@example.org",
            "Content-Type: text/plain; charset=utf-8",
            "Content-Transfer-Encoding: base64",
            body="aHR0cHM6Ly9leGFtcGxlLm9yZy9mcm9tLWJhc2U2NA==\r\n",
        )
        parsed = parse_email(raw)
        self.assertEqual([u.url for u in parsed.urls], ["https://example.org/from-base64"])

    def test_latin1_body_is_decoded(self):
        raw = (
            b"From: a@example.org\r\n"
            b"Content-Type: text/plain; charset=iso-8859-1\r\n\r\n"
            b"caf\xe9 https://example.org/cafe\r\n"
        )
        parsed = parse_email(raw)
        self.assertEqual([u.url for u in parsed.urls], ["https://example.org/cafe"])

    def test_unknown_charset_falls_back(self):
        raw = (
            b"From: a@example.org\r\n"
            b'Content-Type: text/plain; charset="x-unknown"\r\n\r\n'
            b"https://example.org/still-parsed\r\n"
        )
        parsed = parse_email(raw)
        self.assertEqual([u.url for u in parsed.urls], ["https://example.org/still-parsed"])

    def test_forms_are_parsed(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: text/html; charset="utf-8"',
            body=(
                '<form action="http://198.51.100.23/login.php" method="post">'
                '<input name="user"><input type="PASSWORD" name="pw"></form>'
            ),
        )
        parsed = parse_email(raw)
        self.assertEqual(len(parsed.forms), 1)
        self.assertEqual(parsed.forms[0].action, "http://198.51.100.23/login.php")
        self.assertEqual(parsed.forms[0].host, "198.51.100.23")
        self.assertTrue(parsed.forms[0].has_password_input)

    def test_anchor_mismatch_is_parsed(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: text/html; charset="utf-8"',
            body='<a href="http://198.51.100.23/login">https://www.microsoft.com/account</a>',
        )
        parsed = parse_email(raw)
        self.assertEqual(len(parsed.anchor_mismatches), 1)
        mismatch = parsed.anchor_mismatches[0]
        self.assertEqual(mismatch.host, "198.51.100.23")
        self.assertEqual(mismatch.claimed_host, "www.microsoft.com")

    def test_no_html_means_no_forms_or_mismatches(self):
        parsed = parse_headers("From: a@example.org", body="plain body")
        self.assertEqual(parsed.forms, ())
        self.assertEqual(parsed.anchor_mismatches, ())


class AttachmentTests(unittest.TestCase):
    def test_dangerous_and_safe_attachments(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: multipart/mixed; boundary="b1"',
            body=(
                "--b1\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
                "--b1\r\nContent-Type: application/pdf\r\n"
                "Content-Disposition: attachment; filename=\"Report.pdf\"\r\n"
                "Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQ=\r\n"
                "--b1\r\nContent-Type: text/html\r\n"
                "Content-Disposition: attachment; filename=\"Invoice.pdf.html\"\r\n"
                "Content-Transfer-Encoding: base64\r\n\r\nPGh0bWw+\r\n"
                "--b1--\r\n"
            ),
        )
        parsed = parse_email(raw)
        self.assertEqual([a.filename for a in parsed.attachments], ["Report.pdf", "Invoice.pdf.html"])
        self.assertEqual([a.dangerous for a in parsed.attachments], [False, True])

    def test_attachment_without_filename_gets_placeholder(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: multipart/mixed; boundary="b1"',
            body=(
                "--b1\r\nContent-Type: application/octet-stream\r\n"
                "Content-Disposition: attachment\r\n\r\nAAAA\r\n"
                "--b1--\r\n"
            ),
        )
        parsed = parse_email(raw)
        self.assertEqual(parsed.attachments[0].filename, "(unnamed)")
        self.assertFalse(parsed.attachments[0].dangerous)

    def test_attachment_html_is_not_scanned_as_body(self):
        raw = build(
            "From: a@example.org",
            'Content-Type: multipart/mixed; boundary="b1"',
            body=(
                "--b1\r\nContent-Type: text/html\r\n"
                "Content-Disposition: attachment; filename=\"page.html\"\r\n\r\n"
                '<a href="http://10.0.0.1/x">http://10.0.0.1/x</a>\r\n'
                "--b1--\r\n"
            ),
        )
        parsed = parse_email(raw)
        self.assertEqual(parsed.urls, ())
        self.assertEqual(len(parsed.attachments), 1)

    def test_dangerous_filename_helper(self):
        dangerous = [
            "invoice.exe", "run.scr", "script.js", "macro.docm", "sheet.xlsm",
            "deck.pptm", "page.html", "page.htm", "image.svg", "shortcut.lnk",
            "setup.msi", "archive.jar", "command.bat", "command.cmd", "shell.ps1",
            "INVOICE.PDF.EXE", "  report.HTML  ",
        ]
        safe = ["report.pdf", "photo.png", "notes.txt", "data.csv", "archive.zip", "noextension", ""]
        for name in dangerous:
            with self.subTest(name=name):
                self.assertTrue(is_dangerous_filename(name))
        for name in safe:
            with self.subTest(name=name):
                self.assertFalse(is_dangerous_filename(name))


if __name__ == "__main__":
    unittest.main()
