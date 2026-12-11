"""Unified git diff parser, provider secret signatures, and Shannon entropy analyzer."""
import fnmatch
import math
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


def shannon_entropy(data: str) -> float:
    """Computes Shannon entropy in bits per character."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Redacts the middle of a detected secret for safe diagnostic output."""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


_PROVIDER_PATTERNS: Tuple[Tuple[str, str, re.Pattern], ...] = (
    ("GITHUB_TOKEN", "critical", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("OPENAI_API_KEY", "critical", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_API_KEY", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AWS_ACCESS_KEY", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", "high", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("SLACK_TOKEN", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("STRIPE_LIVE_KEY", "critical", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("PEM_PRIVATE_KEY", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT_TOKEN", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("BASIC_AUTH_URL", "high", re.compile(r"https?://[A-Za-z0-9._-]+:[^/\s@]{6,}@[A-Za-z0-9.-]+")),
)

_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|AUTH_KEY|CLIENT_SECRET)[A-Z0-9_]*\s*[:=]\s*["']([A-Za-z0-9+/=_\-]{16,})["']"""
)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_PLACEHOLDER_HINTS = ("example", "placeholder", "changeme", "your_api_key", "dummy", "test_key", "xxxxxx")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class DiffLine:
    file_path: str
    line_number: int
    content: str


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    severity: str
    file_path: str
    line_number: int
    masked_preview: str
    entropy: float
    message: str


@dataclass
class DiffScanReport:
    clean: bool
    files_scanned: int
    lines_scanned: int
    findings: List[SecretFinding] = field(default_factory=list)


def parse_unified_diff(diff_text: str) -> List[DiffLine]:
    """Parses unified git diff output and extracts only newly added lines with target line numbers."""
    added_lines: List[DiffLine] = []
    current_file = ""
    current_line = 0
    in_binary = False

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            parts = raw_line.split(" ")
            b_part = parts[-1] if len(parts) >= 4 else ""
            current_file = b_part[2:] if b_part.startswith("b/") else b_part
            current_line = 0
            in_binary = False
            continue
        if raw_line.startswith("GIT binary patch") or raw_line.startswith("Binary files "):
            in_binary = True
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = ""
            elif target.startswith("b/"):
                current_file = target[2:]
            else:
                current_file = target
            continue
        if raw_line.startswith("--- "):
            continue
        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            continue
        if in_binary or not current_file or current_line == 0:
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added_lines.append(DiffLine(file_path=current_file, line_number=current_line, content=raw_line[1:]))
            current_line += 1
        elif raw_line.startswith(" "):
            current_line += 1
        # Removed lines ('-') do not increment target line number
    return added_lines


class GitDiffSecretScanner:
    """Scans staged git diffs for leaked provider tokens, private keys, JWTs, and high-entropy secrets."""

    def __init__(
        self,
        ignore_globs: Sequence[str] = ("*.lock", "package-lock.json"),
        hex_entropy_threshold: float = 3.0,
        b64_entropy_threshold: float = 4.0,
        ignore_comment: str = "secret-precheck: ignore",
    ) -> None:
        self.ignore_globs = tuple(ignore_globs)
        self.hex_entropy_threshold = hex_entropy_threshold
        self.b64_entropy_threshold = b64_entropy_threshold
        self.ignore_comment = ignore_comment

    def _is_ignored_file(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, pat) for pat in self.ignore_globs)

    @staticmethod
    def _is_placeholder(candidate: str) -> bool:
        low = candidate.lower()
        if any(h in low for h in _PLACEHOLDER_HINTS):
            return True
        if len(set(candidate)) <= 3:
            return True
        if _UUID_RE.match(candidate):
            return True
        return False

    def scan_diff(self, diff_text: str) -> DiffScanReport:
        added = parse_unified_diff(diff_text)
        findings: List[SecretFinding] = []
        files_seen = set()
        lines_scanned = 0

        for dl in added:
            if self._is_ignored_file(dl.file_path):
                continue
            files_seen.add(dl.file_path)
            lines_scanned += 1
            if self.ignore_comment in dl.content:
                continue

            matched_spans: List[Tuple[int, int]] = []
            for rule_id, severity, pattern in _PROVIDER_PATTERNS:
                for m in pattern.finditer(dl.content):
                    token = m.group(0)
                    if self._is_placeholder(token):
                        continue
                    matched_spans.append((m.start(), m.end()))
                    findings.append(
                        SecretFinding(
                            rule_id=rule_id,
                            severity=severity,
                            file_path=dl.file_path,
                            line_number=dl.line_number,
                            masked_preview=mask_secret(token),
                            entropy=round(shannon_entropy(token), 3),
                            message=f"Detected {rule_id} in staged diff",
                        )
                    )

            for m in _ASSIGNMENT_RE.finditer(dl.content):
                span = (m.start(1), m.end(1))
                if any(not (span[1] <= s[0] or span[0] >= s[1]) for s in matched_spans):
                    continue
                val = m.group(1)
                if self._is_placeholder(val):
                    continue
                ent = shannon_entropy(val)
                thresh = self.hex_entropy_threshold if _HEX_RE.match(val) else self.b64_entropy_threshold
                if ent >= thresh:
                    findings.append(
                        SecretFinding(
                            rule_id="HIGH_ENTROPY_SECRET",
                            severity="high",
                            file_path=dl.file_path,
                            line_number=dl.line_number,
                            masked_preview=mask_secret(val),
                            entropy=round(ent, 3),
                            message=f"High-entropy credential assignment (H={ent:.2f} >= {thresh:.2f})",
                        )
                    )

        return DiffScanReport(
            clean=len(findings) == 0,
            files_scanned=len(files_seen),
            lines_scanned=lines_scanned,
            findings=findings,
        )

    def scan_staged_repo(self, repo_path: str = ".") -> DiffScanReport:
        proc = subprocess.run(
            ["git", "-C", repo_path, "diff", "--cached", "--unified=0"],
            capture_output=True,
            text=True,
            check=True,
        )
        return self.scan_diff(proc.stdout)
