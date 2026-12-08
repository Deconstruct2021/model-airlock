"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from model_airlock import __version__
from model_airlock.constants import DISCLAIMER
from model_airlock.report import render
from model_airlock.scanner import scan_path

USAGE_EXIT = 64


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"error: {message}", file=sys.stderr)
        raise SystemExit(USAGE_EXIT)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="model-airlock",
        description=(
            "Scan a local model folder, repository snapshot, or custom-node folder "
            "and report heuristic risk signals. "
            + DISCLAIMER
        ),
    )
    parser.add_argument("--version", action="version", version=f"model-airlock {__version__}")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path", help="File or directory to scan")
    format_group = scan.add_mutually_exclusive_group()
    format_group.add_argument("--json", action="store_true", help="Write a JSON report to stdout")
    format_group.add_argument(
        "--markdown",
        action="store_true",
        help="Write a Markdown report to stdout",
    )
    scan.add_argument(
        "-o",
        "--output",
        help="Write the report to this path instead of stdout",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help(sys.stderr)
        return USAGE_EXIT
    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return USAGE_EXIT
    try:
        result = scan_path(target)
    except OSError as exc:
        print(f"error: {exc.strerror or exc.__class__.__name__}", file=sys.stderr)
        return USAGE_EXIT
    fmt = "json" if args.json else "markdown" if args.markdown else "text"
    report = render(result, fmt)
    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"error: could not write report: {exc.strerror or exc.__class__.__name__}", file=sys.stderr)
            return USAGE_EXIT
    else:
        sys.stdout.write(report)
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
