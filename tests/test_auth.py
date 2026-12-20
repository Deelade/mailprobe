"""Tests for SPF, DKIM and DMARC header parsing."""

import unittest

from mailprobe.auth import (
    normalize_header,
    parse_authentication_results,
    parse_dkim_signature,
    parse_received_spf,
    summarize_auth,
)


class AuthenticationResultsTests(unittest.TestCase):
    def test_single_header_with_all_three_methods(self):
        results = parse_authentication_results(
            ["mx.example; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org"]
        )
        self.assertEqual(results, {"spf": ["pass"], "dkim": ["pass"], "dmarc": ["pass"]})

    def test_folded_and_uppercase_header(self):
        results = parse_authentication_results(
            ["mx.example;\r\n SPF=FAIL smtp.mailfrom=bad.example;\r\n\tDKIM=NONE header.d=none;\r\n DMARC=FAIL header.from=bad.example"]
        )
        self.assertEqual(results, {"spf": ["fail"], "dkim": ["none"], "dmarc": ["fail"]})

    def test_multiple_headers_accumulate_in_order(self):
        results = parse_authentication_results(
            [
                "mx1.example; spf=softfail smtp.mailfrom=a.example; dkim=fail header.d=b.example",
                "mx2.example; spf=pass smtp.mailfrom=a.example; dkim=pass header.d=b.example; dmarc=fail",
            ]
        )
        self.assertEqual(results["spf"], ["softfail", "pass"])
        self.assertEqual(results["dkim"], ["fail", "pass"])
        self.assertEqual(results["dmarc"], ["fail"])

    def test_unrelated_fields_are_ignored(self):
        results = parse_authentication_results(
            ["mx.example; x-spf=pass; smtp.mailfrom=example.org; header.d=example.org; policy.dmarc=none"]
        )
        self.assertEqual(results, {"spf": [], "dkim": [], "dmarc": []})

    def test_missing_spaces_around_equals(self):
        results = parse_authentication_results(["mx.example; spf = pass; dkim = FAIL"])
        self.assertEqual(results["spf"], ["pass"])
        self.assertEqual(results["dkim"], ["fail"])

    def test_values_are_lowercased(self):
        results = parse_authentication_results(["mx.example; spf=SoftFail; dmarc=FAIL"])
        self.assertEqual(results["spf"], ["softfail"])
        self.assertEqual(results["dmarc"], ["fail"])

    def test_empty_input(self):
        self.assertEqual(
            parse_authentication_results([]),
            {"spf": [], "dkim": [], "dmarc": []},
        )


class ReceivedSpfTests(unittest.TestCase):
    def test_statuses_are_parsed(self):
        values = [
            "pass (mx.example designates 203.0.113.25 as permitted sender)",
            "Fail (mx.example does not designate 198.51.100.41)",
            "softfail (domain owner discourages use of this host)",
            "neutral (mx.example)",
            "none (no SPF record)",
            "temperror (DNS timeout)",
            "permerror (syntax error)",
        ]
        self.assertEqual(
            parse_received_spf(values),
            ["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"],
        )

    def test_unknown_leading_word_is_ignored(self):
        self.assertEqual(parse_received_spf(["maybe (weird)", "Error in processing"]), [])

    def test_empty_values_are_ignored(self):
        self.assertEqual(parse_received_spf(["", "   "]), [])

    def test_leading_whitespace_and_case(self):
        self.assertEqual(parse_received_spf(["  PASS (ok)"]), ["pass"])


class SummarizeAuthTests(unittest.TestCase):
    def test_combined_summary(self):
        summary = summarize_auth(
            ["mx.example; spf=pass; dkim=pass; dmarc=pass"],
            ["fail (mx.example: domain does not designate)"],
        )
        self.assertEqual(summary.spf, ("pass", "fail"))
        self.assertEqual(summary.dkim, ("pass",))
        self.assertEqual(summary.dmarc, ("pass",))
        self.assertEqual(summary.received_spf, ("fail",))
        self.assertEqual(summary.header_count, 1)

    def test_no_headers(self):
        summary = summarize_auth([], [])
        self.assertEqual(summary.spf, ())
        self.assertEqual(summary.dkim, ())
        self.assertEqual(summary.dmarc, ())
        self.assertEqual(summary.header_count, 0)
        self.assertEqual(summary.received_spf, ())

    def test_authentication_results_without_dmarc(self):
        summary = summarize_auth(["mx.example; spf=pass; dkim=pass"], [])
        self.assertEqual(summary.dmarc, ())
        self.assertEqual(summary.header_count, 1)

    def test_multiple_auth_headers_counted(self):
        summary = summarize_auth(
            ["mx1.example; spf=pass", "mx2.example; spf=fail; dmarc=fail"],
            [],
        )
        self.assertEqual(summary.header_count, 2)
        self.assertEqual(summary.spf, ("pass", "fail"))

    def test_to_dict(self):
        summary = summarize_auth(["mx.example; spf=pass; dkim=fail; dmarc=none"], [])
        self.assertEqual(
            summary.to_dict(),
            {
                "spf": ["pass"],
                "dkim": ["fail"],
                "dmarc": ["none"],
                "authentication_results_headers": 1,
                "received_spf": [],
            },
        )


class DkimSignatureTests(unittest.TestCase):
    def test_standard_tags(self):
        signature = parse_dkim_signature(
            "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=mail2026; t=1797585161; bh=abc=; b=def"
        )
        self.assertEqual(signature.domain, "example.org")
        self.assertEqual(signature.selector, "mail2026")
        self.assertEqual(signature.algorithm, "rsa-sha256")

    def test_folded_header_and_quotes(self):
        signature = parse_dkim_signature(
            'v=1; a=ed25519-sha256;\r\n d="Mail.Example.ORG.";\r\n s="sel1"; b=abc\r\n def'
        )
        self.assertEqual(signature.domain, "mail.example.org")
        self.assertEqual(signature.selector, "sel1")
        self.assertEqual(signature.algorithm, "ed25519-sha256")

    def test_missing_tags(self):
        signature = parse_dkim_signature("v=1; b=abc")
        self.assertEqual(signature.domain, "")
        self.assertEqual(signature.selector, "")
        self.assertEqual(signature.algorithm, "")

    def test_empty_header(self):
        signature = parse_dkim_signature("")
        self.assertEqual((signature.domain, signature.selector, signature.algorithm), ("", "", ""))

    def test_first_occurrence_of_duplicate_tag_wins(self):
        signature = parse_dkim_signature("d=first.example; d=second.example; s=s1")
        self.assertEqual(signature.domain, "first.example")


class NormalizeHeaderTests(unittest.TestCase):
    def test_collapses_whitespace_and_folding(self):
        self.assertEqual(normalize_header("a\r\n  b\t c"), "a b c")

    def test_strips_edges(self):
        self.assertEqual(normalize_header("  padded  "), "padded")


if __name__ == "__main__":
    unittest.main()
