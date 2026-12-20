"""Tests for URL extraction, defanging and domain classification."""

import unittest

from mailprobe.urls import (
    analyze_url,
    credential_keywords,
    defang_url,
    edit_distance,
    extract_urls,
    find_url_strings,
    host_of,
    is_ip_literal,
    is_punycode,
    lookalike_brand,
    registrable_domain,
)


class FindUrlStringsTests(unittest.TestCase):
    def test_plain_text_with_trailing_punctuation(self):
        text = "Open https://example.org/reports/q4, then http://example.net/x."
        self.assertEqual(
            find_url_strings(text),
            ["https://example.org/reports/q4", "http://example.net/x"],
        )

    def test_www_host_without_scheme(self):
        self.assertEqual(find_url_strings("visit www.example.org/docs."), ["www.example.org/docs"])

    def test_urls_in_html_attributes(self):
        html = '<a href="https://example.org/a?x=1&y=2">https://example.org/b</a>'
        self.assertEqual(
            find_url_strings(html),
            ["https://example.org/a?x=1&y=2", "https://example.org/b"],
        )

    def test_stops_at_brackets_quotes_and_spaces(self):
        self.assertEqual(find_url_strings("(https://example.org/a)"), ["https://example.org/a"])
        self.assertEqual(find_url_strings("' https://example.org/b '"), ["https://example.org/b"])
        self.assertEqual(find_url_strings("<https://example.org/c>"), ["https://example.org/c"])

    def test_ftp_and_hxxp_like_strings(self):
        self.assertEqual(find_url_strings("ftp://files.example.org/pub"), ["ftp://files.example.org/pub"])
        self.assertEqual(find_url_strings("hxxps://example.org/x"), [])

    def test_no_match_for_bare_words(self):
        self.assertEqual(find_url_strings("email me at alice@example.org"), [])
        self.assertEqual(find_url_strings("no links here at all"), [])

    def test_trailing_query_ampersand_is_stripped(self):
        self.assertEqual(find_url_strings("https://example.org/a?x=1&"), ["https://example.org/a?x=1"])

    def test_empty_input(self):
        self.assertEqual(find_url_strings(""), [])
        self.assertEqual(find_url_strings(None), [])


class DefangTests(unittest.TestCase):
    def test_https_url(self):
        self.assertEqual(
            defang_url("https://evil.example.com/login?next=a.b"),
            "hxxps://evil[.]example[.]com/login?next=a.b",
        )

    def test_http_url(self):
        self.assertEqual(
            defang_url("http://198.51.100.23/login/verify.php"),
            "hxxp://198[.]51[.]100[.]23/login/verify.php",
        )

    def test_ftp_url(self):
        self.assertEqual(defang_url("ftp://files.example.org/x"), "fxp://files[.]example[.]org/x")

    def test_url_without_scheme(self):
        self.assertEqual(defang_url("www.example.org/path"), "www[.]example[.]org/path")

    def test_ipv6_url_keeps_scheme(self):
        self.assertEqual(defang_url("https://[2001:db8::1]/x"), "hxxps://[2001:db8::1]/x")

    def test_dots_in_path_are_kept(self):
        self.assertEqual(defang_url("https://example.org/archive.tar.gz"), "hxxps://example[.]org/archive.tar.gz")


class RegistrableDomainTests(unittest.TestCase):
    def test_simple_domains(self):
        self.assertEqual(registrable_domain("example.com"), "example.com")
        self.assertEqual(registrable_domain("mail.example.com"), "example.com")
        self.assertEqual(registrable_domain("a.b.c.example.com"), "example.com")

    def test_multi_part_suffixes(self):
        self.assertEqual(registrable_domain("mail.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("shop.example.com.au"), "example.com.au")
        self.assertEqual(registrable_domain("www.example.org.uk"), "example.org.uk")

    def test_single_label_and_empty(self):
        self.assertEqual(registrable_domain("localhost"), "localhost")
        self.assertEqual(registrable_domain(""), "")
        self.assertEqual(registrable_domain(None), "")

    def test_case_and_trailing_dot(self):
        self.assertEqual(registrable_domain("WWW.Example.COM."), "example.com")

    def test_ip_addresses_stay_whole(self):
        self.assertEqual(registrable_domain("198.51.100.23"), "198.51.100.23")
        self.assertEqual(registrable_domain("2001:db8::1"), "2001:db8::1")


class AnalyzeUrlTests(unittest.TestCase):
    def test_basic_https_url(self):
        info = analyze_url("https://www.example.org/reports/q4", "text")
        self.assertEqual(info.scheme, "https")
        self.assertEqual(info.host, "www.example.org")
        self.assertEqual(info.domain, "example.org")
        self.assertEqual(info.context, "text")
        self.assertEqual(info.defanged, "hxxps://www[.]example[.]org/reports/q4")
        self.assertFalse(info.ip_literal)
        self.assertFalse(info.shortener)
        self.assertFalse(info.punycode)
        self.assertEqual(info.credential_keywords, ())

    def test_www_url_without_scheme(self):
        info = analyze_url("www.example.org/x", "html")
        self.assertEqual(info.scheme, "")
        self.assertEqual(info.host, "www.example.org")
        self.assertEqual(info.context, "html")

    def test_ipv4_literal_url(self):
        info = analyze_url("http://198.51.100.23/login/verify.php?account=update")
        self.assertTrue(info.ip_literal)
        self.assertEqual(info.host, "198.51.100.23")
        self.assertEqual(info.domain, "198.51.100.23")
        self.assertEqual(info.credential_keywords, ("login", "verify", "account", "update"))

    def test_ipv6_literal_url(self):
        info = analyze_url("https://[2001:db8::1]/admin")
        self.assertTrue(info.ip_literal)
        self.assertEqual(info.host, "2001:db8::1")

    def test_shortener_host(self):
        self.assertTrue(analyze_url("https://bit.ly/3xYzAbC").shortener)
        self.assertTrue(analyze_url("https://www.tinyurl.com/abc").shortener)
        self.assertFalse(analyze_url("https://notbit.ly.example.org/abc").shortener)

    def test_punycode_host(self):
        info = analyze_url("https://xn--mcrosoft-5za.com/secure")
        self.assertTrue(info.punycode)
        self.assertEqual(info.domain, "xn--mcrosoft-5za.com")

    def test_all_shortener_hosts_are_recognized(self):
        hosts = [
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
            "cutt.ly", "rb.gy", "shorturl.at", "buff.ly", "rebrand.ly",
            "tiny.cc", "lnkd.in", "s.id", "bl.ink", "t.ly", "v.gd",
            "qrco.de", "shorte.st", "adf.ly", "bit.do", "soo.gd",
            "clck.ru", "u.to",
        ]
        for host in hosts:
            with self.subTest(host=host):
                self.assertTrue(analyze_url(f"https://{host}/abc").shortener)

    def test_credential_keywords_are_unique_and_ordered(self):
        info = analyze_url("https://example.org/account/login/verify-account?password=reset")
        self.assertEqual(info.credential_keywords, ("account", "login", "verify", "password"))

    def test_percent_encoded_keywords(self):
        self.assertEqual(
            credential_keywords("https://example.org/%6cogin?next=verify"),
            ("login", "verify"),
        )

    def test_plain_paths_have_no_keywords(self):
        self.assertEqual(credential_keywords("https://example.org/reports/q4-2026"), ())

    def test_url_without_host_returns_none(self):
        self.assertIsNone(analyze_url("https:///nohost"))

    def test_extract_urls_returns_in_order(self):
        urls = extract_urls("https://a.example.org/1 http://b.example.net/2", "text")
        self.assertEqual([u.host for u in urls], ["a.example.org", "b.example.net"])
        self.assertEqual([u.context for u in urls], ["text", "text"])


class LookalikeTests(unittest.TestCase):
    def test_similar_paypal_domains(self):
        cases = {
            "paypa1.com": "paypal.com",
            "paypall.com": "paypal.com",
            "paypal-secure.net": "paypal.com",
            "secure-paypal.com": "paypal.com",
            "paypallogin.com": "paypal.com",
            "paypal.net": "paypal.com",
        }
        for domain, brand in cases.items():
            with self.subTest(domain=domain):
                self.assertEqual(lookalike_brand(domain), brand)

    def test_microsoft_and_outlook(self):
        self.assertEqual(lookalike_brand("microsoft-verify.com"), "microsoft.com")
        self.assertEqual(lookalike_brand("rnicrosoft.com"), None)
        self.assertEqual(lookalike_brand("outlook-verify.net"), "outlook.com")
        self.assertEqual(lookalike_brand("secure-office-login.example"), "office.com")

    def test_brand_with_two_part_suffix(self):
        self.assertEqual(lookalike_brand("barclays.net"), "barclays.co.uk")

    def test_subdomains_use_registrable_domain(self):
        self.assertEqual(lookalike_brand("login.paypa1.com"), "paypal.com")
        self.assertEqual(lookalike_brand("mail.microsoft-verify.com"), "microsoft.com")

    def test_legitimate_domains_are_not_flagged(self):
        for domain in [
            "paypal.com", "microsoft.com", "example.com", "pineapple.com",
            "googleapis.com", "github.io", "paypal.me", "microsoftonline.com",
            "198.51.100.23", "", "localhost",
        ]:
            with self.subTest(domain=domain):
                self.assertIsNone(lookalike_brand(domain))

    def test_unrelated_domains(self):
        self.assertIsNone(lookalike_brand("example.org"))
        self.assertIsNone(lookalike_brand("mail-relay.net"))
        self.assertIsNone(lookalike_brand("xn--mcrosoft-5za.com"))

    def test_edit_distance(self):
        self.assertEqual(edit_distance("paypal", "paypa1"), 1)
        self.assertEqual(edit_distance("paypal", "paypal"), 0)
        self.assertEqual(edit_distance("", "abc"), 3)
        self.assertEqual(edit_distance("abc", ""), 3)
        self.assertEqual(edit_distance("kitten", "sitting"), 3)


class HelperTests(unittest.TestCase):
    def test_host_of(self):
        self.assertEqual(host_of("https://WWW.Example.org/x"), "www.example.org")
        self.assertEqual(host_of("www.example.org"), "www.example.org")
        self.assertEqual(host_of("mailto:alice@example.org"), "")

    def test_is_ip_literal(self):
        self.assertTrue(is_ip_literal("198.51.100.23"))
        self.assertTrue(is_ip_literal("2001:db8::1"))
        self.assertFalse(is_ip_literal("example.org"))
        self.assertFalse(is_ip_literal(""))

    def test_is_punycode(self):
        self.assertTrue(is_punycode("xn--mcrosoft-5za.com"))
        self.assertTrue(is_punycode("mail.xn--bcher-kva.example"))
        self.assertFalse(is_punycode("example.org"))
        self.assertFalse(is_punycode("xnmicrosoft.com"))


if __name__ == "__main__":
    unittest.main()
