import contextlib
import io
import json
import os
import tempfile
import unittest
from git_secret_diff_precheck import (
    GitDiffSecretScanner,
    mask_secret,
    parse_unified_diff,
    shannon_entropy,
)
from git_secret_diff_precheck.cli import main


class TestGitSecretDiffPrecheck(unittest.TestCase):
    def test_unified_diff_parser_tracks_added_line_numbers(self):
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/a.py\n"
            "@@ -10,3 +10,3 @@\n"
            " keep\n"
            "-old\n"
            "+new_line\n"
        )
        lines = parse_unified_diff(diff)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].file_path, "a.py")
        self.assertEqual(lines[0].line_number, 11)
        self.assertEqual(lines[0].content, "new_line")

    def test_detects_provider_tokens_aws_pem_and_jwt(self):
        diff = (
            "diff --git a/keys.env b/keys.env\n"
            "--- a/keys.env\n"
            "+++ b/keys.env\n"
            "@@ -0,0 +1,4 @@\n"
            "+GH=ghp_1234567890abcdef1234567890abcdef1234\n"
            "+AWS=AKIAIOSFODNN7EXAMPLE1\n"
            "+JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
            "+-----BEGIN RSA PRIVATE KEY-----\n"
        )
        report = GitDiffSecretScanner().scan_diff(diff)
        self.assertFalse(report.clean)
        rules = {f.rule_id for f in report.findings}
        self.assertIn("GITHUB_TOKEN", rules)
        self.assertIn("JWT_TOKEN", rules)
        self.assertIn("PEM_PRIVATE_KEY", rules)
        for f in report.findings:
            self.assertNotIn("1234567890abcdef", f.masked_preview)

    def test_high_entropy_assignment_detected_and_uuid_ignored(self):
        diff = (
            "diff --git a/cfg.py b/cfg.py\n"
            "--- a/cfg.py\n"
            "+++ b/cfg.py\n"
            "@@ -1,0 +1,3 @@\n"
            '+API_KEY = "q9W2eR5tY8uI1oP4aS7dF0gH3jK6lZ9xC2vB"\n'
            '+REQUEST_SECRET = "550e8400-e29b-41d4-a716-446655440000"\n'
            '+TEST_TOKEN = "your_api_key_placeholder_12345"\n'
        )
        report = GitDiffSecretScanner().scan_diff(diff)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].rule_id, "HIGH_ENTROPY_SECRET")
        self.assertGreater(shannon_entropy("q9W2eR5tY8uI1oP4aS7dF0gH3jK6lZ9xC2vB"), 4.0)

    def test_inline_ignore_comment_and_deleted_lines_skipped(self):
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-OLD_KEY = 'sk-1234567890abcdef1234567890abcdef'\n"
            "+FAKE_KEY = 'sk-1234567890abcdef1234567890abcdef'  # secret-precheck: ignore\n"
        )
        report = GitDiffSecretScanner().scan_diff(diff)
        self.assertTrue(report.clean)

    def test_mask_secret_helper(self):
        self.assertEqual(mask_secret("abcd"), "****")
        self.assertEqual(mask_secret("ghp_1234567890wxyz"), "ghp_...wxyz")

    def test_cli_demo_and_diff_file_mode(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["clean"])
        self.assertGreaterEqual(len(data["findings"]), 2)

        with tempfile.NamedTemporaryFile("w", suffix=".diff", delete=False, encoding="utf-8") as tmp:
            tmp.write("diff --git a/x.txt b/x.txt\n--- a/x.txt\n+++ b/x.txt\n@@ -0,0 +1 @@\n+hello\n")
            path = tmp.name
        try:
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--diff-file", path, "--fail-on-secrets"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["clean"])
        finally:
            os.remove(path)
