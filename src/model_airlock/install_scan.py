"""Checks for install files that pull packages or run code."""

from __future__ import annotations

import re
from pathlib import Path

from model_airlock.constants import MAX_TEXT_BYTES
from model_airlock.findings import Finding

_REQ_NAME = re.compile(r"(?i)^(?:requirements.*|constraints)\.txt$")
_SHELL_SUFFIXES = {".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1"}
_DEP_ARRAY = re.compile(
    r"(?im)^[ \t]*(?:dependencies|install_requires|requires)[ \t]*=[ \t]*\[(.*?)\]",
    re.S,
)
_QUOTED = re.compile(r"""(['"])(.*?)\1""")
_PIP = re.compile(r"(?i)\b(?:pip3?|python(?:3)?\s+-m\s+pip|py\s+-m\s+pip)\s+install\b")
_CURL = re.compile(r"(?i)\b(?:curl|wget|invoke-webrequest|iwr|start-bitstransfer)\b")
_PIPE = re.compile(
    r"(?i)\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python(?:3)?|pwsh|powershell)\b"
)
_PYTHON_C = re.compile(r"(?i)\bpython(?:3)?\s+-c\b|\b(?:invoke-expression|iex)\b|-encodedcommand\b|-enc\b")
_VCS = re.compile(r"(?i)^(git|hg|svn|bzr)\+|.*\s@\s+(?:git\+|https?://|file://)")


def is_install_file(path: Path) -> bool:
    name = path.name.lower()
    if name in {"setup.py", "setup.cfg", "pyproject.toml", "pipfile", "install.py"}:
        return True
    if _REQ_NAME.match(name):
        return True
    if name.startswith("install.") and path.suffix.lower() in _SHELL_SUFFIXES | {".py"}:
        return True
    return path.suffix.lower() in _SHELL_SUFFIXES


def scan_install_file(path: Path, rel: str) -> list[Finding]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        return [_io(rel, exc)]
    if size > MAX_TEXT_BYTES:
        return [
            Finding(
                "caution",
                "install.skipped",
                rel,
                "Install file is larger than the scan limit and was not fully read.",
                detail=f"Limit is {MAX_TEXT_BYTES} bytes.",
            )
        ]
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [_io(rel, exc)]
    name = path.name.lower()
    suffix = path.suffix.lower()
    if _REQ_NAME.match(name):
        return _scan_requirements(text, rel)
    if name == "setup.py":
        return [
            Finding(
                "caution",
                "install.setup_py",
                rel,
                "setup.py is executed by installers and can run code at install time.",
                line=1,
                detail="Python findings in this file, if any, are reported separately.",
            )
        ]
    if name == "install.py":
        return [
            Finding(
                "caution",
                "install.install_py",
                rel,
                "install.py is a filename installers often execute.",
                line=1,
                detail="Python findings in this file, if any, are reported separately.",
            )
        ]
    if name == "setup.cfg":
        return _scan_setup_cfg(text, rel)
    if name == "pyproject.toml":
        return _scan_pyproject(text, rel)
    if name == "pipfile":
        return _scan_pipfile(text, rel)
    if suffix in _SHELL_SUFFIXES or name.startswith("install."):
        return _scan_script(text, rel)
    return []


def _scan_requirements(text: str, rel: str) -> list[Finding]:
    packages: list[str] = []
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith(("-r ", "--requirement ")):
            findings.append(
                Finding(
                    "caution",
                    "install.requirements_include",
                    rel,
                    "Requirements file includes another requirements file.",
                    line=line_no,
                    detail=line,
                )
            )
            continue
        if lowered.startswith(("--extra-index-url", "--find-links", "--trusted-host")):
            findings.append(
                Finding(
                    "high",
                    "install.index_override",
                    rel,
                    "Requirements file redirects package lookup.",
                    line=line_no,
                    detail=line,
                )
            )
            continue
        if lowered.startswith("--index-url"):
            findings.append(
                Finding(
                    "caution",
                    "install.index_override",
                    rel,
                    "Requirements file sets a package index URL.",
                    line=line_no,
                    detail=line,
                )
            )
            continue
        if lowered.startswith("-"):
            continue
        spec = line
        risky = bool(_VCS.match(spec) or "://" in spec.split(";", 1)[0])
        name = _package_name(spec)
        if name:
            packages.append(name)
        if risky:
            findings.append(
                Finding(
                    "high",
                    "install.remote_requirement",
                    rel,
                    "Requirement points at a remote or version-control location.",
                    line=line_no,
                    detail=spec,
                )
            )
    if packages:
        shown = ", ".join(packages[:15])
        extra = "" if len(packages) <= 15 else f", ... ({len(packages)} total)"
        findings.append(
            Finding(
                "caution",
                "install.requirements",
                rel,
                "Requirements would pull extra packages.",
                line=1,
                detail=shown + extra,
            )
        )
    return findings


def _scan_setup_cfg(text: str, rel: str) -> list[Finding]:
    packages = _cfg_install_requires(text)
    if not packages:
        return []
    return [
        Finding(
            "caution",
            "install.requirements",
            rel,
            "setup.cfg lists packages to install.",
            line=_line_of(text, "install_requires") or 1,
            detail=", ".join(packages[:15]),
        )
    ]


def _scan_pyproject(text: str, rel: str) -> list[Finding]:
    specs: list[str] = []
    for match in _DEP_ARRAY.finditer(text):
        for _quote, value in _QUOTED.findall(match.group(1)):
            if value.strip():
                specs.append(value.strip())
    specs.extend(_poetry_deps(text))
    if not specs:
        return []
    findings: list[Finding] = []
    risky = [spec for spec in specs if _VCS.match(spec) or "://" in spec.split(";", 1)[0]]
    for spec in risky:
        findings.append(
            Finding(
                "high",
                "install.remote_requirement",
                rel,
                "Project metadata points at a remote or version-control requirement.",
                line=_line_of(text, spec) or 1,
                detail=spec,
            )
        )
    names = [_package_name(spec) for spec in specs]
    names = [name for name in names if name]
    findings.append(
        Finding(
            "caution",
            "install.requirements",
            rel,
            "Project metadata would pull extra packages.",
            line=_line_of(text, "dependencies") or 1,
            detail=", ".join(names[:15]),
        )
    )
    return findings


def _scan_pipfile(text: str, rel: str) -> list[Finding]:
    # Pipfile package tables are line oriented: name = "version" or {version = "..."}.
    in_packages = False
    names: list[str] = []
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("["):
            in_packages = stripped.lower() in {"[packages]", "[dev-packages]"}
            continue
        if not in_packages or not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)\s*=\s*(.*)", stripped)
        if not match:
            continue
        name, value = match.group(1), match.group(2)
        if name.lower() == "python":
            continue
        names.append(name)
        if "git" in value.lower() or "http://" in value.lower() or "https://" in value.lower():
            findings.append(
                Finding(
                    "high",
                    "install.remote_requirement",
                    rel,
                    "Pipfile package points at a remote location.",
                    line=line_no,
                    detail=stripped,
                )
            )
    if names:
        findings.append(
            Finding(
                "caution",
                "install.requirements",
                rel,
                "Pipfile would pull extra packages.",
                line=1,
                detail=", ".join(names[:15]),
            )
        )
    return findings


def _scan_script(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _PIPE.search(line) or _PYTHON_C.search(line):
            findings.append(
                Finding(
                    "high",
                    "install.script",
                    rel,
                    "Script line downloads or runs code.",
                    line=line_no,
                    detail=_clip(line),
                )
            )
            continue
        if _PIP.search(line):
            findings.append(
                Finding(
                    "caution",
                    "install.script",
                    rel,
                    "Script line installs packages.",
                    line=line_no,
                    detail=_clip(line),
                )
            )
            continue
        if _CURL.search(line):
            findings.append(
                Finding(
                    "high",
                    "install.script",
                    rel,
                    "Script line invokes a downloader.",
                    line=line_no,
                    detail=_clip(line) + " No checksum verification was found on this line.",
                )
            )
    return findings


def _package_name(spec: str) -> str:
    spec = spec.strip()
    if not spec:
        return ""
    if "@" in spec:
        spec = spec.split("@", 1)[0]
    spec = re.split(r"[<>=!~;\[]", spec, maxsplit=1)[0].strip()
    if spec.lower().startswith(("git+", "hg+", "svn+", "bzr+", "http://", "https://")):
        return spec
    return spec


def _cfg_install_requires(text: str) -> list[str]:
    packages: list[str] = []
    capture = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if not raw.startswith((" ", "\t")) and stripped.startswith("["):
            capture = False
        if re.match(r"(?i)^install_requires\s*=", stripped):
            rest = stripped.split("=", 1)[1].strip()
            capture = True
            if rest:
                packages.extend(_split_cfg_values(rest))
                if not raw.endswith("\\"):
                    capture = False
            continue
        if capture:
            if not raw.startswith((" ", "\t")):
                capture = False
                continue
            if stripped:
                packages.extend(_split_cfg_values(stripped))
    return [item for item in packages if item]


def _split_cfg_values(text: str) -> list[str]:
    parts = re.split(r"\s+", text.strip())
    return [part for part in parts if part and not part.startswith("#")]


def _poetry_deps(text: str) -> list[str]:
    deps: list[str] = []
    section = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        header = re.match(r"\[(.+)\]", stripped)
        if header:
            section = header.group(1).strip().lower()
            continue
        if section not in {"tool.poetry.dependencies", "tool.poetry.dev-dependencies"}:
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)\s*=", stripped)
        if not match:
            continue
        name = match.group(1)
        if name.lower() == "python":
            continue
        deps.append(name)
    return deps


def _line_of(text: str, needle: str) -> int | None:
    for line_no, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return line_no
    return None


def _clip(text: str, limit: int = 160) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _io(rel: str, exc: OSError) -> Finding:
    return Finding(
        "caution",
        "io.unreadable",
        rel,
        "Could not read this file.",
        detail=exc.strerror or "unreadable",
    )
