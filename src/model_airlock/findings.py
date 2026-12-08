"""Finding and scan-result records."""

from __future__ import annotations

from dataclasses import dataclass, field

from model_airlock.constants import EXIT_CODE, SEVERITIES


@dataclass(frozen=True)
class Finding:
    """One risk signal. The scanner never promotes a finding to a safety verdict."""

    severity: str
    rule: str
    path: str
    summary: str
    line: int | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity}")

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "severity": self.severity,
            "rule": self.rule,
            "path": self.path,
            "summary": self.summary,
        }
        if self.line is not None:
            data["line"] = self.line
        if self.detail:
            data["detail"] = self.detail
        return data


def dedup(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[object, ...]] = set()
    ordered: list[Finding] = []
    for finding in findings:
        key = (
            finding.severity,
            finding.rule,
            finding.path,
            finding.line,
            finding.summary,
            finding.detail,
        )
        if key in seen:
            continue
        seen.add(key)
        ordered.append(finding)
    return ordered


def sort_findings(findings: list[Finding]) -> list[Finding]:
    rank = {"high": 0, "caution": 1, "info": 2}
    return sorted(
        findings,
        key=lambda finding: (
            rank[finding.severity],
            finding.path,
            finding.line or 0,
            finding.rule,
            finding.summary,
        ),
    )


@dataclass
class ScanResult:
    target: str
    file_count: int
    findings: list[Finding] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.findings = sort_findings(dedup(self.findings))

    @property
    def counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    @property
    def highest_severity(self) -> str | None:
        if not self.findings:
            return None
        return self.findings[0].severity

    @property
    def exit_code(self) -> int:
        highest = self.highest_severity
        if highest is None:
            return 0
        return EXIT_CODE[highest]
