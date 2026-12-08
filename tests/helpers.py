"""Builders for small synthetic files. Nothing here is loaded or executed."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path


def stack_global(module: str, name: str, *, proto: bool = True, stop: bool = True, invoke: bool = False) -> bytes:
    """Opcode bytes that reference module.name. invoke=True adds an empty REDUCE.

    REDUCE of a real callable is not used by the tests. invoke is for a fake module name.
    """

    mod = module.encode("utf-8")
    qual = name.encode("utf-8")
    body = bytes([0x8C, len(mod)]) + mod + bytes([0x8C, len(qual)]) + qual + bytes([0x93])
    if invoke:
        body += b")" + b"R"
    out = b""
    if proto:
        out += bytes([0x80, 4])
    out += body
    if stop:
        out += b"."
    return out


def proto0_global(module: str, name: str) -> bytes:
    return f"c{module}\n{name}\n.".encode("utf-8")


def safetensors_bytes() -> bytes:
    header = {
        "__metadata__": {"format": "pt"},
        "weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    }
    payload = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return struct.pack("<Q", len(payload)) + payload + b"\x00\x00\x00\x00"


def write_zip_pickle(path: Path, member: str, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(member, payload)
        archive.writestr(member.rsplit("/", 1)[0] + "/data/0" if "/" in member else "data/0", b"\x00\x00\x00\x00")
