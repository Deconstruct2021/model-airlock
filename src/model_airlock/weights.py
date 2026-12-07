"""Weight-file checks: safetensors, pickle checkpoints, and mislabeled bytes."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

from model_airlock.constants import (
    MAX_PICKLE_MEMBER_BYTES,
    PICKLE_EXTENSIONS,
    SAFETENSORS_EXTENSION,
)
from model_airlock.findings import Finding
from model_airlock.pickle_scan import GlobalUse, WalkResult, walk_pickle

HIGH_MODULE_ROOTS = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "commands",
    "pty",
    "socket",
    "ctypes",
    "shutil",
    "webbrowser",
    "antigravity",
    "runpy",
    "code",
    "codeop",
    "marshal",
    "pickle",
    "_pickle",
    "http",
    "urllib",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "telnetlib",
    "smtplib",
    "poplib",
    "imaplib",
    "xmlrpc",
    "importlib",
    "zipimport",
    "pkgutil",
    "site",
    "sys",
    "pathlib",
    "tempfile",
    "glob",
    "multiprocessing",
    "ensurepip",
    "pip",
    "builtins",
    "__builtin__",
    "__builtins__",
    "_codecs",
    "codecs",
    "encodings",
    "base64",
    "binascii",
    "zlib",
    "gzip",
    "bz2",
    "lzma",
}

HIGH_NAMES = {
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "rmtree",
    "breakpoint",
}

SAFE_BUILTINS = {
    "bytearray",
    "bytes",
    "dict",
    "list",
    "set",
    "frozenset",
    "tuple",
    "int",
    "float",
    "complex",
    "str",
    "bool",
    "slice",
    "range",
    "object",
    "type",
}

TYPICAL_ROOTS = {"torch", "numpy", "collections", "copyreg"}

SUSPICIOUS_OPCODES = {"EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID"}

_WEIGHT_EXTENSIONS = PICKLE_EXTENSIONS | {SAFETENSORS_EXTENSION}
_SMALL_TRY = 64 * 1024 * 1024


def is_weight_filename(path: Path) -> bool:
    return path.suffix.lower() in _WEIGHT_EXTENSIONS


def classify_global(module: str, name: str) -> str:
    """Return ``high``, ``typical``, or ``unexpected``."""

    root = module.split(".", 1)[0]
    if root in {"builtins", "__builtin__", "__builtins__"}:
        if name in SAFE_BUILTINS:
            return "typical"
        return "high"
    if root in HIGH_MODULE_ROOTS or name in HIGH_NAMES:
        return "high"
    if root in TYPICAL_ROOTS or any(module == item or module.startswith(item + ".") for item in TYPICAL_ROOTS):
        return "typical"
    return "unexpected"


def scan_weight_file(path: Path, rel: str) -> list[Finding]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            prefix = handle.read(512)
    except OSError as exc:
        return [_unreadable(rel, exc)]

    suffix = path.suffix.lower()
    if size == 0:
        return [
            Finding(
                "caution",
                "weights.empty",
                rel,
                "Weight file is empty, so there is nothing to inspect.",
            )
        ]
    if _is_lfs_pointer(prefix):
        return [
            Finding(
                "caution",
                "weights.lfs_pointer",
                rel,
                "File is a Git LFS pointer, not the weight bytes.",
                detail="The pointer text was not followed and nothing was downloaded.",
            )
        ]
    if _is_html(prefix):
        return [
            Finding(
                "caution",
                "weights.html_page",
                rel,
                "Content looks like HTML rather than weight bytes.",
                detail="A download may have saved an error page or a login page under a weight filename.",
            )
        ]
    if suffix == ".pth" and _looks_like_site_pth(prefix):
        return [
            Finding(
                "caution",
                "weights.site_pth",
                rel,
                "This .pth file looks like a Python site path hook.",
                detail="Lines that start with import run when the interpreter starts. The file was not executed.",
            )
        ]

    if _is_zip(prefix):
        return _scan_zip(path, rel, suffix, size)

    header = _safetensors_header(path, size)
    if header is not None:
        return [_safetensors_finding(rel, suffix, header)]

    if _looks_like_pickle(prefix) or suffix in {".pkl", ".pickle"} or (
        suffix in PICKLE_EXTENSIONS and size <= _SMALL_TRY
    ):
        return _scan_pickle_path(path, rel, suffix, size)

    return [_unrecognized(rel, suffix)]


def _unreadable(rel: str, exc: OSError) -> Finding:
    return Finding(
        "caution",
        "io.unreadable",
        rel,
        "Could not read this file.",
        detail=exc.strerror or "unreadable",
    )


def _is_lfs_pointer(prefix: bytes) -> bool:
    return prefix.startswith(b"version https://git-lfs.github.com/spec/v1")


def _looks_like_site_pth(prefix: bytes) -> bool:
    try:
        text = prefix.decode("utf-8")
    except UnicodeDecodeError:
        return False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("import ") or stripped.startswith("import\t"):
            return True
    return False


def _is_html(prefix: bytes) -> bool:
    stripped = prefix.lstrip().lower()
    return stripped.startswith((b"<!doctype html", b"<html", b"<head"))


def _is_zip(prefix: bytes) -> bool:
    return prefix.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))


def _looks_like_pickle(prefix: bytes) -> bool:
    return len(prefix) >= 2 and prefix[0] == 0x80 and prefix[1] <= 6


def _safetensors_header(path: Path, size: int) -> dict | None:
    try:
        with path.open("rb") as handle:
            raw_len = handle.read(8)
            if len(raw_len) < 8:
                return None
            (header_len,) = struct.unpack("<Q", raw_len)
            if header_len <= 1 or header_len > 50_000_000 or 8 + header_len > size:
                return None
            payload = handle.read(header_len)
    except OSError:
        return None
    if len(payload) < header_len:
        return None
    try:
        obj = json.loads(payload)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    tensors = [key for key in obj if key != "__metadata__"]
    if not tensors:
        return None
    sample = obj[tensors[0]]
    if not isinstance(sample, dict):
        return None
    if not {"dtype", "shape", "data_offsets"} <= set(sample):
        return None
    return obj


def _safetensors_finding(rel: str, suffix: str, header: dict) -> Finding:
    tensor_count = len([key for key in header if key != "__metadata__"])
    detail = (
        f"Header lists {tensor_count} tensor record(s). "
        "Safetensors does not embed pickle opcodes. "
        "That says nothing about who published the tensors."
    )
    if suffix in PICKLE_EXTENSIONS:
        return Finding(
            "info",
            "weights.safetensors_extension",
            rel,
            "Content matches a safetensors header, but the filename extension is commonly used for pickle checkpoints.",
            detail=detail,
        )
    return Finding(
        "info",
        "weights.safetensors",
        rel,
        "Content matches a safetensors header.",
        detail=detail,
    )


def _unrecognized(rel: str, suffix: str) -> Finding:
    return Finding(
        "caution",
        "weights.unrecognized",
        rel,
        "Weight file did not match safetensors, a zip checkpoint, or a pickle protocol header.",
        detail=(
            f"Extension {suffix or '(none)'} was not interpreted further. "
            "The bytes were not executed."
        ),
    )


def _scan_pickle_path(path: Path, rel: str, suffix: str, size: int) -> list[Finding]:
    try:
        with path.open("rb") as handle:
            walked = walk_pickle(handle, size)
    except OSError as exc:
        return [_unreadable(rel, exc)]
    if not _recognized_pickle(walked):
        if suffix in {".pkl", ".pickle"}:
            return [
                Finding(
                    "caution",
                    "pickle.parse_error",
                    rel,
                    "File name says pickle, but the bytes did not parse as a pickle stream.",
                    detail=walked.error or "no pickle opcodes recognized",
                )
            ]
        return [_unrecognized(rel, suffix)]
    findings = _findings_from_walk(rel, suffix, walked)
    if suffix == SAFETENSORS_EXTENSION:
        findings.insert(
            0,
            Finding(
                "high",
                "weights.mislabeled",
                rel,
                "Filename says safetensors, but the bytes look like a pickle stream.",
                detail="A loader that trusts the extension could still be pointed at pickle instructions.",
            ),
        )
    return findings


def _recognized_pickle(walked: WalkResult) -> bool:
    if walked.protocol is not None or walked.saw_stop or walked.globals:
        return True
    if walked.opcode_count >= 2:
        return True
    return False


def _scan_zip(path: Path, rel: str, suffix: str, _size: int) -> list[Finding]:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        return [
            Finding(
                "caution",
                "weights.bad_zip",
                rel,
                "File starts like a zip archive but could not be opened.",
                detail=str(exc.__class__.__name__),
            )
        ]
    findings: list[Finding] = []
    if suffix == SAFETENSORS_EXTENSION:
        findings.append(
            Finding(
                "high",
                "weights.mislabeled",
                rel,
                "Filename says safetensors, but the bytes are a zip archive.",
                detail="PyTorch checkpoints are often zip archives that contain pickle instructions.",
            )
        )
    try:
        members = archive.infolist()
    except (zipfile.BadZipFile, OSError):
        archive.close()
        return findings + [
            Finding(
                "caution",
                "weights.bad_zip",
                rel,
                "Zip archive could not be listed.",
            )
        ]
    pickle_members = []
    for info in members:
        if info.is_dir():
            continue
        member_name = info.filename
        if _member_escapes(member_name):
            findings.append(
                Finding(
                    "caution",
                    "weights.zip_member_path",
                    rel,
                    "Zip member name points outside the archive folder.",
                    detail=f"Member name: {_short(member_name)}",
                )
            )
        if _is_pickle_member(info):
            pickle_members.append(info)
    if not pickle_members:
        # Probe a few small members that start with a pickle protocol byte.
        probed = 0
        for info in members:
            if info.is_dir() or info.file_size == 0 or info.file_size > 2_000_000:
                continue
            if _member_escapes(info.filename):
                continue
            probed += 1
            if probed > 20:
                break
            try:
                with archive.open(info, "r") as handle:
                    prefix = handle.read(2)
            except (zipfile.BadZipFile, OSError, RuntimeError):
                continue
            if _looks_like_pickle(prefix):
                pickle_members.append(info)
    if not pickle_members:
        findings.append(
            Finding(
                "caution",
                "weights.zip_without_pickle",
                rel,
                "Zip archive has no pickle member this scanner could inspect.",
                detail="Tensor storage may still be inside, but no pickle instructions were read.",
            )
        )
        archive.close()
        return findings

    for info in pickle_members:
        member_rel = f"{rel}!{_display_member(info.filename)}"
        if info.file_size > MAX_PICKLE_MEMBER_BYTES:
            findings.append(
                Finding(
                    "caution",
                    "pickle.parse_error",
                    member_rel,
                    "Pickle member is larger than the scan limit and was not fully read.",
                    detail=f"Limit is {MAX_PICKLE_MEMBER_BYTES} bytes.",
                )
            )
            continue
        try:
            with archive.open(info, "r") as handle:
                walked = walk_pickle(handle, info.file_size)
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            findings.append(
                Finding(
                    "caution",
                    "io.unreadable",
                    member_rel,
                    "Could not read a zip member.",
                    detail=exc.__class__.__name__,
                )
            )
            continue
        findings.extend(_findings_from_walk(member_rel, suffix, walked))
    archive.close()
    return findings


def _is_pickle_member(info: zipfile.ZipInfo) -> bool:
    name = info.filename.replace("\\", "/").lower()
    base = name.rsplit("/", 1)[-1]
    return base.endswith(".pkl") or base.endswith(".pickle") or base in {"pickle"}


def _member_escapes(name: str) -> bool:
    parts = Path(name.replace("\\", "/")).parts
    return name.startswith("/") or ".." in parts


def _display_member(name: str) -> str:
    if _member_escapes(name):
        return "escaped-member/" + Path(name).name
    return name.replace("\\", "/")


def _short(text: str, limit: int = 120) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _findings_from_walk(rel: str, suffix: str, walked: WalkResult) -> list[Finding]:
    findings: list[Finding] = []
    merged = _merge_globals(walked.globals)
    highs = []
    unexpected = []
    typical = []
    for item in merged:
        kind = classify_global(item.module, item.name)
        label = f"{item.module}.{item.name}"
        if kind == "high":
            highs.append(item)
        elif kind == "unexpected":
            unexpected.append(item)
        else:
            typical.append(label)

    protocol = "not declared" if walked.protocol is None else str(walked.protocol)
    detail_parts = [f"Pickle protocol: {protocol}."]
    if typical:
        shown = ", ".join(typical[:12])
        extra = "" if len(typical) <= 12 else ", ..."
        detail_parts.append(
            "Globals that are common in weight files or plain containers: "
            f"{shown}{extra}. Those names are still pickle instructions."
        )
    if walked.error:
        detail_parts.append(f"Parse note: {walked.error}")
    if not walked.saw_stop and not walked.error:
        detail_parts.append("STOP opcode was not seen.")
    findings.append(
        Finding(
            "caution",
            "pickle.executable",
            rel,
            "Pickle opcodes are present. Loading this file would run those instructions.",
            detail=" ".join(detail_parts),
        )
    )
    for item in highs:
        invoked = "It would be called while loading." if item.invoked else "It is referenced and would be imported while loading."
        count = f" Seen {item.count} time(s)." if item.count > 1 else ""
        findings.append(
            Finding(
                "high",
                "pickle.dangerous_global",
                rel,
                f"Pickle references {item.module}.{item.name}.",
                detail=(
                    f"Opcode {item.opcode} at byte offset {item.offset}. {invoked}{count} "
                    "The bytes were not unpickled."
                ),
            )
        )
    for item in unexpected:
        count = f" Seen {item.count} time(s)." if item.count > 1 else ""
        findings.append(
            Finding(
                "caution",
                "pickle.unexpected_global",
                rel,
                f"Pickle references {item.module}.{item.name}, which is outside the usual tensor-rebuilder set.",
                detail=f"Opcode {item.opcode} at byte offset {item.offset}.{count}",
            )
        )
    for op in walked.suspicious_opcodes:
        if op.name == "OVERSIZED_STRING":
            findings.append(
                Finding(
                    "info",
                    "pickle.long_string",
                    rel,
                    "A very long pickle string was skipped while reconstructing global names.",
                    detail=op.detail,
                )
            )
            continue
        if op.name == "STACK_GLOBAL" and "not plain strings" in op.detail:
            findings.append(
                Finding(
                    "caution",
                    "pickle.unexpected_global",
                    rel,
                    "STACK_GLOBAL used operands this walker could not read as strings.",
                    detail=f"Byte offset {op.offset}.",
                )
            )
            continue
        if op.name in SUSPICIOUS_OPCODES or op.name.startswith("EXT") or op.name.endswith("PERSID"):
            findings.append(
                Finding(
                    "high",
                    "pickle.suspicious_opcode",
                    rel,
                    f"Pickle uses {op.name}, which can dispatch to loader-defined behavior.",
                    detail=f"Byte offset {op.offset}. {op.detail}".strip(),
                )
            )
    if not walked.saw_stop and walked.error and not merged and not walked.suspicious_opcodes:
        # The format finding already includes the parse note. Add an explicit parse rule
        # when the file claimed to be a pickle and produced no globals.
        if suffix in PICKLE_EXTENSIONS | {SAFETENSORS_EXTENSION}:
            findings.append(
                Finding(
                    "caution",
                    "pickle.parse_error",
                    rel,
                    "Pickle parse stopped before a complete instruction stream was read.",
                    detail=walked.error,
                )
            )
    return findings


class _MergedGlobal:
    def __init__(self, use: GlobalUse) -> None:
        self.module = use.module
        self.name = use.name
        self.offset = use.offset
        self.opcode = use.opcode
        self.invoked = use.invoked
        self.count = 1

    def add(self, use: GlobalUse) -> None:
        self.count += 1
        if use.invoked:
            self.invoked = True
            self.opcode = use.opcode
            self.offset = use.offset


def _merge_globals(uses: list[GlobalUse]) -> list[_MergedGlobal]:
    merged: dict[tuple[str, str], _MergedGlobal] = {}
    order: list[tuple[str, str]] = []
    for use in uses:
        key = (use.module, use.name)
        if key not in merged:
            merged[key] = _MergedGlobal(use)
            order.append(key)
        else:
            merged[key].add(use)
    return [merged[key] for key in order]
