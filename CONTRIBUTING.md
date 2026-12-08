# Contributing

Thanks for helping improve model-airlock. The tool reports heuristic risk signals for people who download models and custom nodes. It is not a security guarantee, and changes should keep that promise obvious.

## Setup

Python 3.10 or newer is required. From a checkout:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

The scanner's runtime dependencies stay empty. Tests use pytest. Do not add a network client, a paid API, or telemetry.

## Adding a check

- Put the check behind a stable rule id such as `python.network_call`.
- Assign a severity of `info`, `caution`, or `high`, and explain the signal in one sentence.
- Include a file path and a line number when the source has one. For pickle opcodes, include the byte offset in the detail.
- Never declare a target safe, clean, or free of risk. An unknown or failed parse is a signal or a limitation, not a pass.
- Do not execute the file under test. In particular, do not unpickle bytes, do not import scanned modules, and do not run shell snippets.

## Fixtures

Tests should build small synthetic files in a temporary directory, or use the checked-in example under `examples/mini-model`.

- Do not add real malware, weaponized documents, or copies of untrusted downloads.
- A pickle fixture may name a dangerous callable so the walker can see the opcode. Do not call that callable, and do not `pickle.load` the fixture.
- Keep examples, comments, commit messages, and docs generic. Do not add personal data, private paths, or machine-specific details.

## Pull requests

Include a test that fails before the change and passes after it. If the README sample output changes, regenerate it from `examples/mini-model` and paste the new report.

Run `python -m pytest` before opening the pull request.
