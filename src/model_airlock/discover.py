"""Walk a file or directory without following links out of the tree."""

from __future__ import annotations

import os
from pathlib import Path

from model_airlock.constants import SKIP_DIRS


def display_target(path: Path) -> str:
    return path.as_posix()


def relative_posix(root: Path, file: Path) -> str:
    if root.is_file():
        return root.name
    try:
        rel = file.resolve().relative_to(root.resolve())
    except ValueError:
        rel = Path(file.name)
    text = rel.as_posix()
    return text or file.name


def iter_scan_files(root: Path) -> tuple[list[Path], list[Path]]:
    """Return (files, symlink directories that were not followed)."""

    if root.is_symlink():
        return [root], []
    if root.is_file():
        return [root], []

    files: list[Path] = []
    linked_dirs: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept: list[str] = []
        for name in dirnames:
            candidate = Path(dirpath) / name
            if name in SKIP_DIRS:
                continue
            if candidate.is_symlink():
                linked_dirs.append(candidate)
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            files.append(Path(dirpath) / name)
    files.sort(key=lambda item: item.as_posix())
    linked_dirs.sort(key=lambda item: item.as_posix())
    return files, linked_dirs
