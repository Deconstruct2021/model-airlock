"""The checked-in example is synthetic and matches the documented report."""

from __future__ import annotations

from pathlib import Path

from model_airlock.report import render_text
from model_airlock.scanner import scan_path

EXAMPLE = Path("examples/mini-model")
ROOT = Path(__file__).resolve().parents[1]


def test_example_folder_reports_the_documented_signals(monkeypatch):
    monkeypatch.chdir(ROOT)
    result = scan_path(EXAMPLE)
    rules = {item.rule for item in result.findings}
    assert "pickle.dangerous_global" in rules
    assert "pickle.executable" in rules
    assert "python.trust_remote_code" in rules
    assert "python.network_call" in rules
    assert "python.custom_modeling" in rules
    assert "config.auto_map" in rules
    assert "weights.safetensors" in rules
    assert "binary.unreadable" in rules
    assert "install.requirements" in rules
    assert "install.remote_requirement" in rules
    assert "install.script" in rules
    assert result.exit_code == 3
    assert result.target == "examples/mini-model"


def test_readme_sample_matches_the_example_report(monkeypatch):
    monkeypatch.chdir(ROOT)
    report = render_text(scan_path(EXAMPLE))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert report.strip() in readme
    assert "not a security guarantee" in readme
