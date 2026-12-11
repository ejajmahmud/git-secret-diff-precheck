"""Git Secret Diff Precheck: unified diff parser, provider signature & entropy scanner."""
from .core import (
    DiffLine,
    DiffScanReport,
    GitDiffSecretScanner,
    SecretFinding,
    mask_secret,
    parse_unified_diff,
    shannon_entropy,
)

__version__ = "0.1.0"
__all__ = [
    "DiffLine",
    "DiffScanReport",
    "GitDiffSecretScanner",
    "SecretFinding",
    "mask_secret",
    "parse_unified_diff",
    "shannon_entropy",
]
