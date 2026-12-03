"""Command-line entry point. Reads log text from a file or stdin, writes the redacted text, and reports counts on stderr."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .redact import RULE_NAMES, redact

EXIT_OK = 0
EXIT_INVALID = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-redactor-regex", description="Redact personal data and secrets from log text."
    )
    parser.add_argument("log", nargs="?", type=Path, help="log file (default: standard input)")
    parser.add_argument("--out", type=Path, help="write redacted text here (default: standard output)")
    parser.add_argument("--only", action="append", choices=RULE_NAMES, help="run only these rules; repeat to add more")
    parser.add_argument("--quiet", action="store_true", help="do not print the counts")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        text = args.log.read_text(encoding="utf-8") if args.log else sys.stdin.read()
    except (OSError, UnicodeDecodeError) as exc:
        print(f"log-redactor-regex: cannot read input: {exc}", file=sys.stderr)
        return EXIT_INVALID
    result = redact(text, tuple(args.only) if args.only else None)
    if args.out:
        try:
            args.out.write_text(result.text, encoding="utf-8")
        except OSError as exc:
            print(f"log-redactor-regex: cannot write output: {exc}", file=sys.stderr)
            return EXIT_INVALID
    else:
        sys.stdout.write(result.text)
    if not args.quiet:
        summary = ", ".join(f"{k}={v}" for k, v in sorted(result.counts.items())) or "none"
        print(f"redacted {result.total}: {summary}", file=sys.stderr)
    return EXIT_OK
