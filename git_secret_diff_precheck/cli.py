"""CLI for Git Secret Diff Precheck."""
import argparse
import json
from typing import List, Optional
from .core import GitDiffSecretScanner

_DEMO_DIFF = """diff --git a/src/config.py b/src/config.py
index 1111111..2222222 100644
--- a/src/config.py
+++ b/src/config.py
@@ -10,2 +10,4 @@ TIMEOUT = 30
+GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890"
+API_SECRET = "9xK2mP7qL4vR8wN1zT6yB3cF5hJ0dG9sA2eW4uQ"
"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Scan staged git diffs for secrets and high-entropy credentials")
    parser.add_argument("--diff-file", help="Path to unified diff file")
    parser.add_argument("--staged", help="Path to git repository to scan staged changes")
    parser.add_argument("--fail-on-secrets", action="store_true", help="Exit 1 if secrets are found")
    args = parser.parse_args(argv)

    scanner = GitDiffSecretScanner()
    if args.staged:
        report = scanner.scan_staged_repo(args.staged)
    elif args.diff_file:
        with open(args.diff_file, "r", encoding="utf-8") as fh:
            report = scanner.scan_diff(fh.read())
    else:
        report = scanner.scan_diff(_DEMO_DIFF)

    print(json.dumps({
        "clean": report.clean,
        "filesScanned": report.files_scanned,
        "linesScanned": report.lines_scanned,
        "findings": [
            {
                "ruleId": f.rule_id,
                "severity": f.severity,
                "file": f.file_path,
                "line": f.line_number,
                "maskedPreview": f.masked_preview,
                "entropy": f.entropy,
                "message": f.message,
            }
            for f in report.findings
        ],
    }, indent=2))
    if args.fail_on_secrets and not report.clean:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
