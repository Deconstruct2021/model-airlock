"""Guards for the public tree: no unpickling, no network client, no personal data."""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
BANNED_CALLS = {"eval", "exec", "loads"}


def _python_files(path: Path) -> list[Path]:
    return [item for item in path.rglob("*.py") if ".venv" not in item.parts and "site-packages" not in item.parts]


def test_package_does_not_unpickle_or_call_exec():
    for path in _python_files(SRC):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".", 1)[0] for alias in node.names}
                assert names.isdisjoint({"pickle", "requests", "httpx", "aiohttp", "socket", "subprocess", "urllib"})
            if isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".", 1)[0]
                assert root not in {"pickle", "requests", "httpx", "aiohttp", "socket", "subprocess", "urllib"}
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in BANNED_CALLS


def test_ci_runs_on_three_operating_systems():
    text = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    for name in ("ubuntu-latest", "windows-latest", "macos-latest"):
        assert name in text
    assert "pytest" in text
    assert 'python-version: ["3.10", "3.12"]' in text


def test_version_matches_metadata():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    init = (SRC / "model_airlock" / "__init__.py").read_text(encoding="utf-8")
    assert 'version = "0.1.0"' in project
    assert '__version__ = "0.1.0"' in init
    assert "MIT" in (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Copyright (c) 2026 Deconstruct" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_tree_has_no_emails_or_personal_paths():
    allowed_username = {"README.md", "pyproject.toml"}
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(
            part in {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build"}
            or part.endswith(".egg-info")
            for part in path.parts
        ):
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        text = data.decode("utf-8", errors="replace")
        unix_home = "/" + "Users" + "/"
        windows_home = "C:" + "\\Users"
        assert EMAIL.search(text) is None, path
        assert unix_home not in text
        assert windows_home not in text
        public_repo_owner = "Deconstruct" + "2021"
        if public_repo_owner in text:
            assert path.name in allowed_username, path
