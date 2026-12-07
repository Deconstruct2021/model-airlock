"""Shared wording and exit-code mapping."""

from __future__ import annotations

DISCLAIMER = (
    "This scan is a heuristic aid and not a security guarantee. "
    "model-airlock does not run the files it inspects, and it reports risk signals only. "
    "An empty report leaves the risk unknown, because these checks can miss things."
)

SEVERITIES = ("high", "caution", "info")

# Highest severity wins. Usage errors use exit code 64 so they stay distinct.
EXIT_CODE = {"high": 3, "caution": 2, "info": 1}

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".ruff_cache",
}

PICKLE_EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin"}
SAFETENSORS_EXTENSION = ".safetensors"
BINARY_EXTENSIONS = {".pyd", ".so", ".dll", ".dylib", ".exe"}

MAX_TEXT_BYTES = 2_000_000
MAX_JSON_BYTES = 2_000_000
MAX_PICKLE_MEMBER_BYTES = 32 * 1024 * 1024
MAX_OPCODES = 2_000_000
MAX_KEPT_STRING = 65_536
