"""Command-line interface: python3 -m netaudit <files or folders> [options]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .models import Severity
from .parser import Config
from .report import render_json, render_markdown, render_text
from .rules import run_rules

CONFIG_SUFFIXES = {".cfg", ".conf", ".txt"}


def collect_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.iterdir() if f.suffix.lower() in CONFIG_SUFFIXES)
        elif p.is_file():
            files.append(p)
    return files


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="netaudit",
        description="Static security audit for Cisco IOS-style network configs.")
    ap.add_argument("paths", nargs="+", help="config files and/or folders of configs")
    ap.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    ap.add_argument("-o", "--out", help="write the report to this file instead of stdout")
    ap.add_argument("--min-severity", default="info",
                    help="only show findings at or above this level (default: info)")
    ap.add_argument("--fail-on", default="high",
                    help="exit with code 1 if any finding is at or above this level, "
                         "or 'none' to always exit 0 (default: high)")
    ap.add_argument("--version", action="version", version=f"netaudit {__version__}")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        min_sev = Severity.parse(args.min_severity)
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    files = collect_files(args.paths)
    if not files:
        print("error: no config files found (looked for .cfg, .conf, .txt)", file=sys.stderr)
        return 2

    results = []
    for f in files:
        all_findings = run_rules(Config.from_file(str(f)))
        shown = [x for x in all_findings if x.severity >= min_sev]
        results.append((f.stem, all_findings, shown))

    if args.format == "json":
        report = render_json(results)
    elif args.format == "md":
        report = render_markdown(results)
    else:
        report = render_text(results, color=(args.out is None and sys.stdout.isatty()))

    if args.out:
        Path(args.out).write_text(report)
        print(f"Report written to {args.out}")
    else:
        print(report)

    if fail_on is not None and any(x.severity >= fail_on for _, fs, _ in results for x in fs):
        return 1
    return 0