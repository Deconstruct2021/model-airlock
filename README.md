# model-airlock

model-airlock is a local, offline scanner for a downloaded AI model folder, a Hugging Face repository snapshot, or a ComfyUI custom-node folder. Run it before you load the folder. It reports risk signals. It never declares a target safe to load.

The scanner is a heuristic aid and not a security guarantee. It does not execute the files it inspects, it does not unpickle checkpoints, and it does not use the network.

## Install

Python 3.10 or newer. There are no runtime dependencies.

```bash
git clone https://github.com/Deconstruct2021/model-airlock.git
cd model-airlock
python -m pip install .
```

On Windows, `py -m pip install .` works the same way. After install, the `model-airlock` command is available when Python's script directory is on `PATH`. `python -m model_airlock` always works.

## Usage

```bash
model-airlock scan ./downloaded-model
model-airlock scan ./custom-node --json
model-airlock scan ./snapshot --markdown -o report.md
```

`scan` accepts a file or a directory. Hidden VCS and virtualenv directories (`.git`, `.venv`, `venv`, `__pycache__`) are skipped. Symbolic links are reported and not followed.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No signals matched these checks |
| 1 | Highest signal is info |
| 2 | Highest signal is caution |
| 3 | Highest signal is high |
| 64 | The path is missing or the command line could not be parsed |

A non-zero code means "read the report." Exit code 1 is informational. For example, a safetensors file is reported as info because the scanner identified the format, not because it found an attack. Exit code 0 leaves the risk unknown: these checks can miss things.

### Sample report

This is the real output of `model-airlock scan examples/mini-model`. The folder is synthetic. It is not a working model, and it is not meant to be executed or unpickled. `checkpoint.pt` names `os.system` in pickle opcodes and does not call it.

```text
model-airlock 0.1.0
Target: examples/mini-model
Files considered: 9

Disclaimer
This scan is a heuristic aid and not a security guarantee. model-airlock does not run the files it inspects, and it reports risk signals only. An empty report leaves the risk unknown, because these checks can miss things.

HIGH (4)
  [pickle.dangerous_global] checkpoint.pt!archive/data.pkl
    Pickle references os.system.
    Opcode STACK_GLOBAL at byte offset 14. It is referenced and would be imported while loading. The bytes were not unpickled.
  [python.trust_remote_code] notes.py:9
    trust_remote_code is set to True.
    Code: trust_remote_code = True Loaders that honor this flag may run custom modelling code.
  [binary.unreadable] plugin.pyd
    Compiled binary. This scanner cannot read what it would do when loaded.
    Extension .pyd. The file was not executed.
  [install.remote_requirement] requirements.txt:2
    Requirement points at a remote or version-control location.
    example-node @ git+https://example.com/example-node.git

CAUTION (6)
  [pickle.executable] checkpoint.pt!archive/data.pkl
    Pickle opcodes are present. Loading this file would run those instructions.
    Pickle protocol: 4.
  [config.auto_map] config.json:3
    Config registers custom code through auto_map.
    Loaders use this map when custom modelling code is trusted.
  [install.script] install.sh:3
    Script line installs packages.
    pip install example-package
  [python.custom_modeling] modeling_example.py
    Custom modelling code is shipped alongside weight files.
    The filename matches a Hugging Face custom-code module. A loader can run it when trust of local or remote code is enabled.
  [python.network_call] notes.py:13
    Network call requests.get runs when the surrounding function runs.
    No checksum verification was found in the same scope. Literal URL: https://example.com/weights.bin
  [install.requirements] requirements.txt:1
    Requirements would pull extra packages.
    numpy, example-node

INFO (1)
  [weights.safetensors] weights.safetensors
    Content matches a safetensors header.
    Header lists 1 tensor record(s). Safetensors does not embed pickle opcodes. That says nothing about who published the tensors.

Summary: 4 high, 6 caution, 1 info
Highest severity: high
Exit code: 3
```

JSON and Markdown use the same findings. JSON includes `disclaimer`, `counts`, `highest_severity`, and `exit_code`.

## What it checks

Signals are grouped into three severities.

- **high** — strong sign of code execution or of a file the scanner cannot read. Examples: a pickle global in `os`, `subprocess`, `builtins`, or a network library; `trust_remote_code` set to true; `eval` / `exec`; `torch.load` without `weights_only=True`; a download that runs at import or first run; a native binary; an install line that fetches and runs code; a requirement that points at a git or HTTP URL.
- **caution** — worth reading before you load the folder. Examples: any pickle checkpoint, including ones whose globals are the usual tensor rebuilders (`torch`, `numpy`, `collections`); custom modelling modules next to weights; `auto_map` in a config; a network call inside a function; a download that appears to compare a checksum; `torch.load(..., weights_only=True)`; requirements that pull extra packages; `setup.py` and `install.py`, because installers execute them.
- **info** — context. A safetensors header is info. A hardcoded URL that does not look like a file download is info. Info is still a signal, not a verdict.

### Pickle checkpoints and safetensors

Extensions `.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, and `.pickle` are treated as weight files. The scanner sniffs the bytes:

- A safetensors header is reported as info. The same bytes under a pickle extension are reported as an extension mismatch. A file named `.safetensors` that is actually a pickle or a zip is high.
- Zip checkpoints (the usual PyTorch layout) are opened and their `.pkl` members are walked. The report cites `file.pt!archive/data.pkl`.
- Pickle opcodes are read with a static walker. `GLOBAL` and `STACK_GLOBAL` names are recovered, including names stored in the memo. Large byte blobs are skipped rather than loaded into memory. The walker never calls `pickle.load`.
- Globals such as `torch._utils._rebuild_tensor_v2` stay at caution on the file, because loading still runs pickle instructions. Globals in modules such as `os`, `subprocess`, `builtins`, `socket`, or `ctypes` are high.
- `EXT*` and persistent-id opcodes are high.
- HTML error pages, Git LFS pointers, empty files, and unrecognized bytes are reported instead of being treated as weights. A `.pth` file whose lines start with `import` is reported as a site-path hook.

### Python shipped with the folder

`.py` files are parsed with `ast`. The scanner looks for:

- `trust_remote_code=True`, and assignments of that name
- custom modelling filenames (`modeling_*.py`, `configuration_*.py`, `modular_*.py`, `tokenization_*.py`) when weight files are in the same tree, otherwise a single caution that Python is shipped beside weights
- `config.json` keys `auto_map` and `trust_remote_code`
- network imports and calls (`requests`, `urllib.request`, `httpx`, `aiohttp`, `socket`, `huggingface_hub` download helpers, and similar)
- whether a download sits at import or first run (module body, class body, `if __name__ == "__main__"`, or a function those call)
- whether the same scope both computes a hash and compares it, or uses `hf_hub_download` / `snapshot_download`
- `subprocess`, `os.system`, `os.popen`, `os.exec*`, `os.startfile`, and command strings that name `curl`, `wget`, or `pip install`
- `eval`, `exec`, and `compile` (a method named `eval`, as in `module.eval()`, is not treated as Python `eval`)
- `pickle.load`, `torch.load`, and `torch.jit.load`
- `base64` / decompress / `marshal` calls, and long base64 blobs

### Binaries and install files

`.pyd`, `.so`, `.dll`, `.dylib`, and `.exe` are high: the scanner cannot read them and does not run them.

`requirements*.txt`, `constraints.txt`, `setup.py`, `setup.cfg`, `pyproject.toml`, `Pipfile`, `install.py`, and shell or PowerShell scripts are scanned for extra packages, index overrides, version-control URLs, `pip install`, and downloaders. A line that pipes `curl` or `wget` into a shell is high.

## Limitations

- The scan does not run code. Behavior inside a binary, a packed archive it does not recognize, or a successful obfuscation can be invisible.
- Checksum detection is structural. A nearby `hashlib` comparison is not proof that the expected hash is correct, or that it is the hash of the downloaded bytes. A missing comparison is not proof that no check exists in a helper the scanner did not model.
- Import-time detection follows direct function calls from module scope. Wrappers, callbacks, and decorators can hide the moment a download runs.
- Dynamic URLs built from pieces, and calls through a local wrapper, can be missed. Method calls such as `session.get("https://...")` are reported when the receiver name looks like a client. `mapping.get(...)` is not treated as a network call.
- The pickle walker understands the standard opcodes and a stack deep enough to recover string globals. A deliberately broken stream, or a `STACK_GLOBAL` whose operands are not plain strings, is reported as far as the walk got.
- Very large Python or JSON files are not fully parsed (the limit is 2 MB). Pickle members inside a zip above 32 MB are not fully read. `.git` and virtualenv directories are skipped.
- Safetensors means the container does not embed pickle opcodes. It does not speak to the tensors, the publisher, or any Python shipped beside the file.
- An empty report, or a report that is only info, leaves the risk unknown.

## Roadmap

- Notebook (`.ipynb`) cells
- GGUF and ONNX identification, still without executing them
- A local, opt-in ignore list for rule ids
- SARIF output
- Tighter tracking of checksums across assignments
- Archives other than zip, when they show up as downloaded checkpoints

## Related work

The author also made [hermes-bumblebee-bridge](https://github.com/Deconstruct2021/hermes-bumblebee-bridge), which became bumblebee-guard in the official Hermes Agent plugin catalog ([NousResearch/hermes-agent#149358](https://github.com/NousResearch/hermes-agent/pull/149358)).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Issues and pull requests are welcome. Please keep fixtures synthetic, and do not add real malware.

## License

MIT. Copyright (c) 2026 Deconstruct. See [LICENSE](LICENSE).
