"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALL_RULE_IDS = [f"PHISH-{number:03d}" for number in range(1, 19)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "mailprobe", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "mailprobe 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("inspect", "examples/clean.eml")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)


class AnalyzeExitCodeTests(unittest.TestCase):
    def test_clean_example_exits_zero(self):
        proc = run_cli("analyze", "examples/clean.eml")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("mailprobe 1.0.0: examples/clean.eml", proc.stdout)
        self.assertIn("Risk: 0/100 (none)", proc.stdout)
        self.assertIn("No findings.", proc.stdout)
        self.assertEqual(proc.stderr, "")

    def test_spoof_example_exits_one(self):
        proc = run_cli("analyze", "examples/spoof.eml")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 6 (critical 0, high 4, medium 2, low 0)", proc.stdout)
        self.assertIn("[HIGH] PHISH-001 SPF failure", proc.stdout)
        self.assertIn("[MEDIUM] PHISH-015 Urgent subject wording", proc.stdout)

    def test_phishing_example_exits_one(self):
        proc = run_cli("analyze", "examples/phishing.eml")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings: 10 (critical 0, high 4, medium 5, low 1)", proc.stdout)
        self.assertIn("[HIGH] PHISH-018 Dangerous attachment", proc.stdout)

    def test_min_severity_critical_ignores_high_findings(self):
        proc = run_cli("analyze", "examples/spoof.eml", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Findings: 6", proc.stdout)

    def test_min_severity_low_passes_clean_message(self):
        proc = run_cli("analyze", "examples/clean.eml", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_low_only_message_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain.eml"
            path.write_text(
                "From: alice@example.org\r\nSubject: Hello\r\n\r\nJust a note.\r\n",
                encoding="utf-8",
            )
            default = run_cli("analyze", str(path))
            low = run_cli("analyze", str(path), "--min-severity", "low")
            medium = run_cli("analyze", str(path), "--min-severity", "medium")
        self.assertEqual(default.returncode, 0)
        self.assertIn("PHISH-004", default.stdout)
        self.assertEqual(low.returncode, 1)
        self.assertEqual(medium.returncode, 0)

    def test_min_severity_invalid_choice(self):
        proc = run_cli("analyze", "examples/clean.eml", "--min-severity", "severe")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid choice", proc.stderr)


class OutputTests(unittest.TestCase):
    def test_json_format_to_stdout(self):
        proc = run_cli("analyze", "examples/phishing.eml", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "mailprobe")
        self.assertEqual(report["summary"]["total"], 10)
        self.assertEqual(len(report["findings"]), 10)

    def test_json_format_clean_message(self):
        proc = run_cli("analyze", "examples/clean.eml", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["risk"], {"score": 0, "level": "none"})
        self.assertEqual(report["findings"], [])

    def test_json_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("analyze", "examples/spoof.eml", "--format", "json", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 6)

    def test_text_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            proc = run_cli("analyze", "examples/clean.eml", "-o", str(out))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            text = out.read_text(encoding="utf-8")
        self.assertIn("No findings.", text)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("analyze", "examples/clean.eml", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("analyze", "examples/clean.eml", "--format", "xml")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid choice", proc.stderr)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file_exits_two(self):
        proc = run_cli("analyze", "examples/does-not-exist.eml")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("mailprobe: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_path_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("analyze", tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a file", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_empty_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.eml"
            path.write_bytes(b"")
            proc = run_cli("analyze", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("empty message", proc.stderr)

    def test_whitespace_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blank.eml"
            path.write_bytes(b"  \r\n \r\n")
            proc = run_cli("analyze", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("empty message", proc.stderr)

    def test_error_output_streams(self):
        proc = run_cli("analyze", "examples/does-not-exist.eml", "--format", "json")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.startswith("mailprobe: error: "))


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("mailprobe 1.0.0: 18 detection rules", proc.stdout)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("PHISH-010 [high] Lookalike brand domain", proc.stdout)
        self.assertIn("MITRE ATT&CK:", proc.stdout)
        self.assertIn("Fix:", proc.stdout)
        self.assertEqual(proc.stderr, "")

    def test_rules_command_accepts_no_extra_flags(self):
        proc = run_cli("rules", "--format", "json")
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
