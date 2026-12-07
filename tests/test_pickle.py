"""Pickle opcode walker and checkpoint classification."""

from __future__ import annotations

import io
import pickle
from pathlib import Path

import pytest

from model_airlock.pickle_scan import walk_pickle
from model_airlock.scanner import scan_path
from model_airlock.weights import classify_global
from tests.helpers import proto0_global, safetensors_bytes, stack_global, write_zip_pickle


class Box:
    def __init__(self, value: int) -> None:
        self.value = value


def test_walker_accepts_stdlib_pickles_without_loading_them():
    for protocol in (0, 1, 2, 3, 4, 5):
        try:
            blob = pickle.dumps({"k": [1, "v", b"abc"]}, protocol=protocol)
        except ValueError:
            continue
        walked = walk_pickle(io.BytesIO(blob), len(blob))
        assert walked.saw_stop, protocol
        assert walked.error is None

    blob = pickle.dumps(Box(1), protocol=4)
    walked = walk_pickle(io.BytesIO(blob), len(blob))
    assert any(item.name == "Box" and item.invoked for item in walked.globals)


def test_stack_global_and_protocol0_names_are_recovered():
    crafted = stack_global("os", "system")
    walked = walk_pickle(io.BytesIO(crafted), len(crafted))
    assert walked.saw_stop
    assert [(item.module, item.name, item.invoked) for item in walked.globals] == [("os", "system", False)]

    classic = proto0_global("subprocess", "Popen")
    walked = walk_pickle(io.BytesIO(classic), len(classic))
    assert [(item.module, item.name) for item in walked.globals] == [("subprocess", "Popen")]


def test_large_byte_blob_does_not_hide_a_later_global():
    payload = b"\x00" * (2 * 1024 * 1024)
    blob = bytearray(stack_global("os", "system", stop=False))
    blob += bytes([0x8E]) + len(payload).to_bytes(8, "little") + payload
    blob += stack_global("subprocess", "Popen", proto=False, stop=True)
    walked = walk_pickle(io.BytesIO(bytes(blob)), len(blob))
    assert walked.error is None
    assert {(item.module, item.name) for item in walked.globals} == {
        ("os", "system"),
        ("subprocess", "Popen"),
    }


def test_classify_global_groups():
    assert classify_global("os", "system") == "high"
    assert classify_global("builtins", "eval") == "high"
    assert classify_global("builtins", "dict") == "typical"
    assert classify_global("torch._utils", "_rebuild_tensor_v2") == "typical"
    assert classify_global("example_mod", "Builder") == "unexpected"


def test_scan_flags_dangerous_pickle_and_not_a_tensor_rebuilder(tmp_path: Path):
    danger = tmp_path / "pytorch_model.bin"
    danger.write_bytes(stack_global("os", "system"))
    benign = tmp_path / "other.pt"
    benign.write_bytes(
        stack_global("collections", "OrderedDict", stop=False)
        + stack_global("torch._utils", "_rebuild_tensor_v2", proto=False, stop=True)
    )
    result = scan_path(tmp_path)
    rules = {(item.path, item.rule, item.severity) for item in result.findings}
    assert ("pytorch_model.bin", "pickle.dangerous_global", "high") in rules
    assert ("pytorch_model.bin", "pickle.executable", "caution") in rules
    assert ("other.pt", "pickle.executable", "caution") in rules
    assert not any(item.path == "other.pt" and item.severity == "high" for item in result.findings)
    benign_hit = next(item for item in result.findings if item.path == "other.pt")
    assert "torch._utils._rebuild_tensor_v2" in benign_hit.detail
    assert result.exit_code == 3


def test_zip_checkpoint_member_is_named_in_the_finding(tmp_path: Path):
    payload = stack_global("os", "system")
    write_zip_pickle(tmp_path / "model.ckpt", "archive/data.pkl", payload)
    result = scan_path(tmp_path / "model.ckpt")
    paths = [item.path for item in result.findings]
    assert any(path.endswith("model.ckpt!archive/data.pkl") for path in paths)
    assert any(item.rule == "pickle.dangerous_global" for item in result.findings)


def test_extension_opcode_is_high(tmp_path: Path):
    blob = bytes([0x80, 4, 0x82, 0x01, 0x2E])  # PROTO 4, EXT1 1, STOP
    target = tmp_path / "odd.pkl"
    target.write_bytes(blob)
    result = scan_path(target)
    assert any(item.rule == "pickle.suspicious_opcode" and item.severity == "high" for item in result.findings)


def test_reduce_marks_the_global_as_invoked(tmp_path: Path):
    target = tmp_path / "called.pkl"
    target.write_bytes(stack_global("example_mod", "Builder", invoke=True))
    result = scan_path(target)
    unexpected = next(item for item in result.findings if item.rule == "pickle.unexpected_global")
    assert "would be called" in unexpected.detail or "Opcode REDUCE" in unexpected.detail


def test_scanner_does_not_call_the_pickle_loader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("unpickle was called")

    monkeypatch.setattr(pickle, "load", boom)
    monkeypatch.setattr(pickle, "loads", boom)
    monkeypatch.setattr(pickle, "Unpickler", boom)
    (tmp_path / "w.bin").write_bytes(stack_global("os", "system"))
    (tmp_path / "ok.safetensors").write_bytes(safetensors_bytes())
    scan_path(tmp_path)
