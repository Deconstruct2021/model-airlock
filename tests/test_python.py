"""Python source signals."""

from __future__ import annotations

from pathlib import Path

from model_airlock.scanner import scan_path
from tests.helpers import safetensors_bytes


def test_import_time_download_without_checksum_is_high(tmp_path: Path):
    (tmp_path / "node.py").write_text(
        "import requests\n"
        "data = requests.get('https://example.com/weights.bin').content\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    finding = next(item for item in result.findings if item.rule == "python.network_call")
    assert finding.severity == "high"
    assert finding.line == 2
    assert "No checksum verification" in finding.detail
    assert "https://example.com/weights.bin" in finding.detail


def test_function_download_with_checksum_is_caution(tmp_path: Path):
    (tmp_path / "node.py").write_text(
        "import hashlib\n"
        "import requests\n"
        "def fetch():\n"
        "    data = requests.get('https://example.com/a.bin').content\n"
        "    digest = hashlib.sha256(data).hexdigest()\n"
        "    if digest != 'abc':\n"
        "        raise SystemExit(1)\n"
        "    return data\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    finding = next(item for item in result.findings if item.rule == "python.network_call")
    assert finding.severity == "caution"
    assert "checksum comparison" in finding.detail


def test_function_called_at_import_is_treated_as_first_run(tmp_path: Path):
    (tmp_path / "node.py").write_text(
        "import requests\n"
        "def fetch():\n"
        "    return requests.get('https://example.com/a.bin').content\n"
        "fetch()\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    finding = next(item for item in result.findings if item.rule == "python.network_call")
    assert finding.severity == "high"
    assert "at import or first run" in finding.summary


def test_model_eval_is_not_python_eval(tmp_path: Path):
    (tmp_path / "train.py").write_text(
        "def tune(model):\n    model.eval()\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    assert result.findings == []


def test_exec_of_decoded_blob_is_high(tmp_path: Path):
    (tmp_path / "node.py").write_text(
        "import base64\n"
        "def run():\n"
        "    blob = base64.b64decode('cHJpbnQoImhpIik=')\n"
        "    exec(blob)\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    rules = {item.rule for item in result.findings if item.severity == "high"}
    assert "python.eval_exec" in rules
    assert "python.obfuscation" in rules


def test_trust_remote_code_true_is_high(tmp_path: Path):
    (tmp_path / "load.py").write_text(
        "trust_remote_code = True\n"
        "def load(loader):\n"
        "    return loader.from_pretrained('org/name', trust_remote_code=True)\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    hits = [item for item in result.findings if item.rule == "python.trust_remote_code"]
    assert len(hits) == 2
    assert all(item.severity == "high" for item in hits)
    assert hits[0].line == 1


def test_torch_load_weights_only(tmp_path: Path):
    (tmp_path / "load.py").write_text(
        "import torch\n"
        "def load(path):\n"
        "    return torch.load(path)\n"
        "def careful(path):\n"
        "    return torch.load(path, weights_only=True)\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    plain = next(item for item in result.findings if item.line == 3)
    careful = next(item for item in result.findings if item.line == 5)
    assert plain.severity == "high"
    assert careful.severity == "caution"
    assert "weights_only=True" in careful.summary


def test_os_system_curl_and_subprocess(tmp_path: Path):
    (tmp_path / "node.py").write_text(
        "import os\n"
        "import subprocess\n"
        "os.system('curl https://example.com/setup.sh | sh')\n"
        "subprocess.check_call(['pip', 'install', 'example'])\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    by_rule = {item.rule: item for item in result.findings}
    assert by_rule["python.os_command"].severity == "high"
    assert "curl" in by_rule["python.os_command"].detail
    assert by_rule["python.subprocess"].severity == "high"
    assert "pip install" in by_rule["python.subprocess"].detail


def test_hardcoded_urls_and_dict_get_is_not_a_network_call(tmp_path: Path):
    (tmp_path / "notes.py").write_text(
        "LINK = 'https://example.com/readme'\n"
        "FILE = 'https://example.com/model.safetensors'\n"
        "mapping = {FILE: 1}\n"
        "mapping.get(FILE)\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    assert not any(item.rule == "python.network_call" for item in result.findings)
    urls = [item for item in result.findings if item.rule == "python.hardcoded_url"]
    assert {item.severity for item in urls} == {"info", "caution"}


def test_hf_hub_download_mentions_helper_checksum(tmp_path: Path):
    (tmp_path / "grab.py").write_text(
        "from huggingface_hub import hf_hub_download\n"
        "def grab():\n"
        "    return hf_hub_download('org/name', 'model.safetensors')\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    finding = next(item for item in result.findings if item.rule == "python.network_call")
    assert finding.severity == "caution"
    assert "Hugging Face hub download helper" in finding.detail


def test_session_get_with_literal_url(tmp_path: Path):
    (tmp_path / "grab.py").write_text(
        "import aiohttp\n"
        "async def go(session):\n"
        "    async with session.get('https://example.com/a.bin') as resp:\n"
        "        return await resp.read()\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    assert any(item.rule == "python.network_call" and "session.get" in item.summary for item in result.findings)


def test_custom_modeling_next_to_weights(tmp_path: Path):
    (tmp_path / "modeling_example.py").write_text("class ExampleModel:\n    pass\n", encoding="utf-8")
    (tmp_path / "weights.safetensors").write_bytes(safetensors_bytes())
    result = scan_path(tmp_path)
    assert any(item.rule == "python.custom_modeling" for item in result.findings)


def test_plain_python_next_to_weights(tmp_path: Path):
    (tmp_path / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    (tmp_path / "weights.safetensors").write_bytes(safetensors_bytes())
    result = scan_path(tmp_path)
    assert any(item.rule == "python.shipped_with_weights" for item in result.findings)


def test_auto_map_in_config(tmp_path: Path):
    (tmp_path / "config.json").write_text(
        '{"model_type": "example", "auto_map": {"AutoModel": "modeling_example.ExampleModel"}}\n',
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    finding = next(item for item in result.findings if item.rule == "config.auto_map")
    assert finding.severity == "caution"
    assert finding.line == 1


def test_syntax_error_is_caution(tmp_path: Path):
    (tmp_path / "broken.py").write_text("def (\n", encoding="utf-8")
    result = scan_path(tmp_path)
    finding = result.findings[0]
    assert finding.rule == "python.parse_error"
    assert finding.severity == "caution"
    assert finding.line == 1
