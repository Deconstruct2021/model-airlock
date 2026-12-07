"""Report rendering, exit codes, and the command line."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from model_airlock.cli import main
from model_airlock.constants import DISCLAIMER
from model_airlock.report import render_json, render_markdown, render_text
from model_airlock.scanner import scan_path
from tests.helpers import safetensors_bytes, stack_global


def _assert_no_safety_verdict(text: str) -> None:
    assert "not a security guarantee" in text
    assert DISCLAIMER in text
    assert re.search(r"\bsafe\b", text, re.IGNORECASE) is None


def test_reports_group_by_severity_and_carry_the_disclaimer(tmp_path: Path):
    (tmp_path / "model.safetensors").write_bytes(safetensors_bytes())
    (tmp_path / "evil.pkl").write_bytes(stack_global("os", "system"))
    result = scan_path(tmp_path)
    text = render_text(result)
    markdown = render_markdown(result)
    payload = json.loads(render_json(result))
    _assert_no_safety_verdict(text)
    _assert_no_safety_verdict(markdown)
    _assert_no_safety_verdict(payload["disclaimer"])
    assert text.index("HIGH") < text.index("CAUTION")
    assert text.index("CAUTION") < text.index("INFO")
    assert payload["exit_code"] == 3
    assert payload["highest_severity"] == "high"
    assert payload["counts"]["high"] >= 1
    assert payload["findings"][0]["severity"] == "high"
    assert "tool" in payload and payload["tool"] == "model-airlock"


def test_empty_directory_exits_zero(tmp_path: Path):
    result = scan_path(tmp_path)
    assert result.findings == []
    assert result.exit_code == 0
    text = render_text(result)
    assert "No risk signals matched these checks." in text
    assert "Highest severity: none" in text


def test_cli_json_markdown_and_output_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    target = tmp_path / "model.safetensors"
    target.write_bytes(safetensors_bytes())
    out = tmp_path / "report.json"
    code = main(["scan", str(target), "--json", "-o", str(out)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["findings"][0]["rule"] == "weights.safetensors"

    code = main(["scan", str(target), "--markdown"])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.startswith("# model-airlock report")
    _assert_no_safety_verdict(captured.out)


def test_cli_usage_errors_do_not_use_severity_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    assert main([]) == 64
    capsys.readouterr()
    assert main(["scan", str(tmp_path / "missing")]) == 64
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(tmp_path), "--json", "--markdown"])
    assert exc.value.code == 64


def test_version_flag(capsys: pytest.CaptureFixture[str]):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "model-airlock 0.1.0" in capsys.readouterr().out
