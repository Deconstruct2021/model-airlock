"""Install scripts, binaries, and weight-format sniffing."""

from __future__ import annotations

from pathlib import Path

from model_airlock.scanner import scan_path
from tests.helpers import safetensors_bytes, stack_global


def test_requirements_and_remote_url(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(
        "numpy==1.26.4\nexample-node @ git+https://example.com/example-node.git\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    by_rule = {item.rule: item for item in result.findings}
    assert by_rule["install.requirements"].severity == "caution"
    assert "numpy" in by_rule["install.requirements"].detail
    assert by_rule["install.remote_requirement"].severity == "high"
    assert by_rule["install.remote_requirement"].line == 2


def test_index_override_and_setup_py(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text(
        "--extra-index-url https://example.com/simple\nrequests\n",
        encoding="utf-8",
    )
    (tmp_path / "setup.py").write_text(
        "import os\nfrom setuptools import setup\n"
        "os.system('pip install example')\n"
        "setup(name='example')\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    rules = {item.rule for item in result.findings}
    assert "install.index_override" in rules
    assert "install.setup_py" in rules
    assert "python.os_command" in rules


def test_install_script_pipe_and_pip(tmp_path: Path):
    (tmp_path / "install.sh").write_text(
        "#!/bin/sh\ncurl https://example.com/setup.sh | sh\npip install example-package\n",
        encoding="utf-8",
    )
    (tmp_path / "quiet.sh").write_text("#!/bin/sh\necho hello\n", encoding="utf-8")
    result = scan_path(tmp_path)
    script_hits = [item for item in result.findings if item.path == "install.sh"]
    assert any(item.severity == "high" and item.line == 2 for item in script_hits)
    assert any(item.severity == "caution" and item.line == 3 for item in script_hits)
    assert not any(item.path == "quiet.sh" for item in result.findings)


def test_pyproject_dependencies(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\ndependencies = [\n  \"numpy>=1.2\",\n  \"git+https://example.com/pkg.git\",\n]\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    assert any(item.rule == "install.requirements" for item in result.findings)
    assert any(item.rule == "install.remote_requirement" and item.severity == "high" for item in result.findings)


def test_binary_extensions_are_unreadable(tmp_path: Path):
    for name in ("plugin.pyd", "libnode.so", "helper.dll", "lib.node.dylib", "tool.exe"):
        (tmp_path / name).write_bytes(b"not a real binary\n")
    result = scan_path(tmp_path)
    flagged = {item.path for item in result.findings if item.rule == "binary.unreadable"}
    assert flagged == {"plugin.pyd", "libnode.so", "helper.dll", "lib.node.dylib", "tool.exe"}
    assert all(item.severity == "high" for item in result.findings)


def test_safetensors_is_info_and_does_not_say_safe(tmp_path: Path):
    target = tmp_path / "model.safetensors"
    target.write_bytes(safetensors_bytes())
    result = scan_path(target)
    assert len(result.findings) == 1
    assert result.findings[0].rule == "weights.safetensors"
    assert result.findings[0].severity == "info"
    assert result.exit_code == 1


def test_pickle_extension_with_safetensors_bytes(tmp_path: Path):
    (tmp_path / "model.bin").write_bytes(safetensors_bytes())
    result = scan_path(tmp_path)
    finding = result.findings[0]
    assert finding.rule == "weights.safetensors_extension"
    assert finding.severity == "info"


def test_mislabeled_safetensors(tmp_path: Path):
    (tmp_path / "model.safetensors").write_bytes(stack_global("os", "system"))
    result = scan_path(tmp_path)
    assert any(item.rule == "weights.mislabeled" and item.severity == "high" for item in result.findings)
    assert any(item.rule == "pickle.dangerous_global" for item in result.findings)


def test_html_lfs_empty_and_unrecognized(tmp_path: Path):
    (tmp_path / "page.bin").write_text("<!DOCTYPE html><html></html>\n", encoding="utf-8")
    (tmp_path / "pointer.pt").write_text(
        "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 1\n",
        encoding="utf-8",
    )
    (tmp_path / "empty.ckpt").write_bytes(b"")
    (tmp_path / "raw.bin").write_bytes(b"\x00\x01\x02\x03raw-floats")
    (tmp_path / "site.pth").write_text("import example_hook\n", encoding="utf-8")
    result = scan_path(tmp_path)
    by_path = {item.path: item.rule for item in result.findings}
    assert by_path["page.bin"] == "weights.html_page"
    assert by_path["pointer.pt"] == "weights.lfs_pointer"
    assert by_path["empty.ckpt"] == "weights.empty"
    assert by_path["raw.bin"] == "weights.unrecognized"
    assert by_path["site.pth"] == "weights.site_pth"


def test_symlink_is_not_followed(tmp_path: Path):
    outside = tmp_path / "outside.py"
    outside.write_text("import os\nos.system('echo hi')\n", encoding="utf-8")
    folder = tmp_path / "folder"
    folder.mkdir()
    link = folder / "link.py"
    try:
        link.symlink_to(outside)
    except OSError:
        return
    result = scan_path(folder)
    assert any(item.rule == "symlink.skipped" for item in result.findings)
    assert not any(item.rule == "python.os_command" for item in result.findings)
