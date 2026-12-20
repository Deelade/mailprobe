"""Tests for the HTML form and link scanner."""

import unittest

from mailprobe.htmlscan import claimed_host, is_anchor_mismatch, scan_html


class ClaimedHostTests(unittest.TestCase):
    def test_url_in_text(self):
        self.assertEqual(claimed_host("https://www.microsoft.com/account"), "www.microsoft.com")

    def test_www_url_in_text(self):
        self.assertEqual(claimed_host("www.paypal.com/signin"), "www.paypal.com")

    def test_bare_domain_in_text(self):
        self.assertEqual(claimed_host("Sign in at microsoft.com now"), "microsoft.com")

    def test_domain_with_path(self):
        self.assertEqual(claimed_host("Visit account.apple.com/settings"), "account.apple.com")

    def test_text_without_domain(self):
        self.assertEqual(claimed_host("Click here to continue"), "")
        self.assertEqual(claimed_host(""), "")


class AnchorMismatchTests(unittest.TestCase):
    def test_ip_href_with_brand_text(self):
        result = is_anchor_mismatch(
            "http://198.51.100.23/login/verify.php?account=update",
            "https://www.microsoft.com/account",
        )
        self.assertEqual(result, ("198.51.100.23", "www.microsoft.com"))

    def test_different_domain(self):
        result = is_anchor_mismatch("https://evil.example/login", "https://paypal.com/signin")
        self.assertEqual(result, ("evil.example", "paypal.com"))

    def test_same_registrable_domain_is_not_a_mismatch(self):
        self.assertIsNone(is_anchor_mismatch("https://login.microsoft.com/oauth", "https://www.microsoft.com/account"))

    def test_text_without_domain_is_not_a_mismatch(self):
        self.assertIsNone(is_anchor_mismatch("https://example.org/page", "Click here"))

    def test_relative_and_non_http_links_are_ignored(self):
        self.assertIsNone(is_anchor_mismatch("/account/login", "https://microsoft.com"))
        self.assertIsNone(is_anchor_mismatch("mailto:alice@example.org", "alice@example.org"))
        self.assertIsNone(is_anchor_mismatch("#top", "https://microsoft.com"))
        self.assertIsNone(is_anchor_mismatch("javascript:void(0)", "https://microsoft.com"))

    def test_empty_href_is_ignored(self):
        self.assertIsNone(is_anchor_mismatch("", "https://microsoft.com"))

    def test_www_link_without_scheme_in_href(self):
        result = is_anchor_mismatch("www.evil.example/login", "paypal.com")
        self.assertEqual(result, ("www.evil.example", "paypal.com"))

    def test_protocol_relative_href(self):
        result = is_anchor_mismatch("//evil.example/login", "paypal.com")
        self.assertEqual(result, ("evil.example", "paypal.com"))


class ScanHtmlTests(unittest.TestCase):
    def test_form_with_password(self):
        forms, mismatches = scan_html(
            '<form action="http://198.51.100.23/login.php" method="post">'
            '<input type="email" name="e"><input type="password" name="p"></form>'
        )
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0].action, "http://198.51.100.23/login.php")
        self.assertEqual(forms[0].host, "198.51.100.23")
        self.assertTrue(forms[0].has_password_input)
        self.assertEqual(mismatches, [])

    def test_form_without_password(self):
        forms, _ = scan_html('<form action="https://example.org/search"><input type="text" name="q"></form>')
        self.assertFalse(forms[0].has_password_input)
        self.assertEqual(forms[0].host, "example.org")

    def test_form_with_relative_action(self):
        forms, _ = scan_html('<form action="/login"><input type="password"></form>')
        self.assertEqual(forms[0].action, "/login")
        self.assertEqual(forms[0].host, "")

    def test_multiple_forms(self):
        forms, _ = scan_html(
            '<form action="https://a.example.org/x"><input type="password"></form>'
            '<form action="https://b.example.org/y"><input type="text"></form>'
        )
        self.assertEqual(len(forms), 2)
        self.assertEqual([f.has_password_input for f in forms], [True, False])

    def test_anchor_mismatch_and_dedupe(self):
        markup = (
            '<a href="http://198.51.100.23/login">https://www.microsoft.com/account</a>'
            '<a href="http://198.51.100.23/login">https://www.microsoft.com/account</a>'
            '<a href="https://bit.ly/abc">Open the secure portal</a>'
        )
        _, mismatches = scan_html(markup)
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0].claimed_host, "www.microsoft.com")
        self.assertEqual(mismatches[0].host, "198.51.100.23")

    def test_nested_anchor_state_resets(self):
        markup = (
            '<a href="https://example.org/1">one</a>'
            '<a href="https://evil.example/2">paypal.com</a>'
        )
        _, mismatches = scan_html(markup)
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0].claimed_host, "paypal.com")

    def test_unclosed_anchor_is_still_checked(self):
        _, mismatches = scan_html('<a href="https://evil.example/x">paypal.com')
        self.assertEqual(len(mismatches), 1)

    def test_empty_markup(self):
        forms, mismatches = scan_html("")
        self.assertEqual(forms, [])
        self.assertEqual(mismatches, [])


if __name__ == "__main__":
    unittest.main()
