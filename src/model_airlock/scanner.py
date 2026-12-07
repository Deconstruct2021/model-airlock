"""Scan a file or directory and collect risk signals."""

from __future__ import annotations

import re
from pathlib import Path

from model_airlock.constants import BINARY_EXTENSIONS, MAX_JSON_BYTES
from model_airlock.discover import display_target, iter_scan_files, relative_posix
from model_airlock.findings import Finding, ScanResult
from model_airlock.install_scan import is_install_file, scan_install_file
from model_airlock.python_scan import is_custom_modeling_name, scan_python_file
from model_airlock.weights import is_weight_filename, scan_weight_file

_AUTO_MAP = re.compile(r"auto_map")
_TRUST = re.compile(r"trust_remote_code")


def scan_path(path: Path) -> ScanResult:
    """Scan ``path``. Raises ``FileNotFoundError`` when it does not exist."""

    if not path.exists():
        raise FileNotFoundError(path)
    files, linked_dirs = iter_scan_files(path)
    findings: list[Finding] = []
    for directory in linked_dirs:
        findings.append(
            Finding(
                "info",
                "symlink.skipped",
                relative_posix(path, directory),
                "Symlink directory was not followed.",
            )
        )
    python_files: list[tuple[Path, str]] = []
    saw_weight = False
    considered = 0
    for file in files:
        considered += 1
        rel = relative_posix(path, file)
        if file.is_symlink():
            findings.append(
                Finding(
                    "info",
                    "symlink.skipped",
                    rel,
                    "Symlink was not followed.",
                )
            )
            continue
        try:
            is_file = file.is_file()
        except OSError as exc:
            findings.append(_io(rel, exc))
            continue
        if not is_file:
            continue
        suffix = file.suffix.lower()
        if suffix in BINARY_EXTENSIONS:
            findings.append(
                Finding(
                    "high",
                    "binary.unreadable",
                    rel,
                    "Compiled binary. This scanner cannot read what it would do when loaded.",
                    detail=f"Extension {suffix}. The file was not executed.",
                )
            )
            continue
        if is_weight_filename(file):
            saw_weight = True
            findings.extend(scan_weight_file(file, rel))
        if suffix == ".py":
            python_files.append((file, rel))
            findings.extend(scan_python_file(file, rel))
        if is_install_file(file):
            findings.extend(scan_install_file(file, rel))
        if suffix == ".json":
            findings.extend(_scan_json(file, rel))
    if saw_weight and python_files:
        findings.extend(_shipped_with_weights(python_files))
    return ScanResult(target=display_target(path), file_count=considered, findings=findings)


def _shipped_with_weights(python_files: list[tuple[Path, str]]) -> list[Finding]:
    custom = [(file, rel) for file, rel in python_files if is_custom_modeling_name(file.name)]
    findings: list[Finding] = []
    if custom:
        for _file, rel in custom:
            findings.append(
                Finding(
                    "caution",
                    "python.custom_modeling",
                    rel,
                    "Custom modelling code is shipped alongside weight files.",
                    detail=(
                        "The filename matches a Hugging Face custom-code module. "
                        "A loader can run it when trust of local or remote code is enabled."
                    ),
                )
            )
        return findings
    names = [rel for _file, rel in python_files[:8]]
    extra = "" if len(python_files) <= 8 else f" ({len(python_files)} Python files)"
    return [
        Finding(
            "caution",
            "python.shipped_with_weights",
            python_files[0][1],
            "Python source is shipped alongside weight files.",
            detail="Files: " + ", ".join(names) + extra,
        )
    ]


def _scan_json(path: Path, rel: str) -> list[Finding]:
    try:
        size = path.stat().st_size
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(MAX_JSON_BYTES)
    except OSError as exc:
        return [_io(rel, exc)]
    findings: list[Finding] = []
    partial = " Only the first part of the file was read." if size > MAX_JSON_BYTES else ""
    auto_line = _line_of(text, "auto_map")
    if auto_line is not None and _AUTO_MAP.search(text):
        findings.append(
            Finding(
                "caution",
                "config.auto_map",
                rel,
                "Config registers custom code through auto_map.",
                line=auto_line,
                detail="Loaders use this map when custom modelling code is trusted." + partial,
            )
        )
    trust_line = _line_of(text, "trust_remote_code")
    if trust_line is not None and _TRUST.search(text):
        window = _line_text(text, trust_line).lower()
        if re.search(r"trust_remote_code[\"']?\s*[:=]\s*true", window) or '"true"' in window:
            severity = "high"
            summary = "Config sets trust_remote_code to true."
        else:
            severity = "caution"
            summary = "Config mentions trust_remote_code."
        findings.append(
            Finding(
                severity,
                "config.trust_remote_code",
                rel,
                summary,
                line=trust_line,
                detail=_line_text(text, trust_line) + partial,
            )
        )
    return findings


def _line_of(text: str, needle: str) -> int | None:
    for line_no, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return line_no
    return None


def _line_text(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if line_no < 1 or line_no > len(lines):
        return ""
    text = lines[line_no - 1].strip()
    if len(text) > 160:
        return text[:157] + "..."
    return text


def _io(rel: str, exc: OSError) -> Finding:
    return Finding(
        "caution",
        "io.unreadable",
        rel,
        "Could not read this file.",
        detail=exc.strerror or "unreadable",
    )
