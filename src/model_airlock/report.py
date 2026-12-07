"""Text, JSON, and Markdown reports."""

from __future__ import annotations

import json

from model_airlock import __version__
from model_airlock.constants import DISCLAIMER
from model_airlock.findings import ScanResult


def render_text(result: ScanResult) -> str:
    lines: list[str] = [
        f"model-airlock {__version__}",
        f"Target: {result.target}",
        f"Files considered: {result.file_count}",
        "",
        "Disclaimer",
        DISCLAIMER,
        "",
    ]
    if not result.findings:
        lines.append("No risk signals matched these checks.")
    else:
        current = None
        for finding in result.findings:
            if finding.severity != current:
                if current is not None:
                    lines.append("")
                current = finding.severity
                lines.append(f"{finding.severity.upper()} ({result.counts[finding.severity]})")
            location = finding.path
            if finding.line is not None:
                location = f"{location}:{finding.line}"
            lines.append(f"  [{finding.rule}] {location}")
            lines.append(f"    {finding.summary}")
            if finding.detail:
                lines.append(f"    {finding.detail}")
        lines.append("")
    counts = result.counts
    highest = result.highest_severity or "none"
    lines.append(
        "Summary: "
        f"{counts['high']} high, {counts['caution']} caution, {counts['info']} info"
    )
    lines.append(f"Highest severity: {highest}")
    lines.append(f"Exit code: {result.exit_code}")
    return "\n".join(lines) + "\n"


def result_payload(result: ScanResult) -> dict[str, object]:
    return {
        "tool": "model-airlock",
        "version": __version__,
        "target": result.target,
        "disclaimer": DISCLAIMER,
        "file_count": result.file_count,
        "highest_severity": result.highest_severity or "none",
        "exit_code": result.exit_code,
        "counts": result.counts,
        "findings": [finding.to_dict() for finding in result.findings],
    }


def render_json(result: ScanResult) -> str:
    return json.dumps(result_payload(result), indent=2) + "\n"


def render_markdown(result: ScanResult) -> str:
    lines: list[str] = [
        "# model-airlock report",
        "",
        f"- Tool version: {__version__}",
        f"- Target: `{result.target}`",
        f"- Files considered: {result.file_count}",
        f"- Highest severity: {result.highest_severity or 'none'}",
        f"- Exit code: {result.exit_code}",
        "",
        "> " + DISCLAIMER,
        "",
    ]
    if not result.findings:
        lines.append("No risk signals matched these checks.")
        lines.append("")
    else:
        current = None
        for finding in result.findings:
            if finding.severity != current:
                current = finding.severity
                lines.append(f"## {finding.severity.title()} ({result.counts[finding.severity]})")
                lines.append("")
            location = finding.path
            if finding.line is not None:
                location = f"{location}:{finding.line}"
            lines.append(f"### `{finding.rule}` — `{location}`")
            lines.append("")
            lines.append(finding.summary)
            lines.append("")
            if finding.detail:
                lines.append(finding.detail)
                lines.append("")
    counts = result.counts
    lines.append("## Summary")
    lines.append("")
    lines.append(
        f"{counts['high']} high, {counts['caution']} caution, {counts['info']} info."
    )
    lines.append("")
    return "\n".join(lines)


def render(result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "markdown":
        return render_markdown(result)
    return render_text(result)
