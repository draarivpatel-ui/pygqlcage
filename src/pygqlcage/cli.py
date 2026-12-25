"""Command-line interface for pygqlcage."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

from .analyzer import audit_graphql
from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError
from .model import GraphQLAuditReport, GraphQLFinding, GraphQLStats
from .policy import PRESET_NAMES, normalize_policy

_BIDI_CONTROLS = frozenset(
    chr(codepoint)
    for codepoint in [0x061C, 0x200E, 0x200F] + list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))
)


def neutralize_text(value: Any) -> str:
    """Replace terminal-hostile control characters with ASCII escapes."""

    text = str(value)
    output = []
    for character in text:
        codepoint = ord(character)
        if character == "\n":
            output.append(character)
        elif character == "\t":
            output.append("  ")
        elif codepoint < 0x20 or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F or character in _BIDI_CONTROLS:
            output.append("\\u%04X" % codepoint)
        else:
            output.append(character)
    return "".join(output)


def _neutralize_json_value(value: Any) -> Any:
    if type(value) is str:
        return neutralize_text(value)
    if isinstance(value, list):
        return [_neutralize_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_neutralize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {neutralize_text(key): _neutralize_json_value(item) for key, item in value.items()}
    return value


class CleanArgumentParser(argparse.ArgumentParser):
    """Argument parser that cannot emit terminal control characters."""

    def _print_message(self, message: str, file: Any = None) -> None:
        if message:
            message = neutralize_text(message)
        super()._print_message(message, file)

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(2, neutralize_text(self.prog + ": error: " + message + "\n"))


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("source", help="GraphQL file to inspect, or - for standard input")
    parser.add_argument("--json", action="store_true", help="write machine-readable JSON")
    parser.add_argument("--preset", choices=PRESET_NAMES, help="use a named security preset")
    parser.add_argument("--max-depth", type=int, default=None, help="maximum effective selection depth")
    parser.add_argument("--max-aliases", type=int, default=None, help="maximum expanded alias count")
    parser.add_argument("--max-bytes", type=int, default=None, help="maximum input byte count")
    parser.add_argument("--allow-introspection", action="store_true", default=None, help="allow __schema and __type fields")


def build_parser() -> argparse.ArgumentParser:
    parser = CleanArgumentParser(
        prog="pygqlcage",
        description="Audit GraphQL executable documents for denial-of-service and introspection risk.",
    )
    parser.add_argument("--version", action="version", version="pygqlcage 1.0.2")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("audit", "validate", "metrics"):
        subparser = subparsers.add_parser(command, help=command + " a GraphQL document")
        _add_common_options(subparser)
    return parser


def _policy_from_args(args: argparse.Namespace) -> Any:
    options: Dict[str, Any] = {}
    for arg_name, policy_name in (
        ("max_depth", "max_depth"),
        ("max_aliases", "max_aliases"),
        ("max_bytes", "max_bytes"),
        ("allow_introspection", "allow_introspection"),
    ):
        value = getattr(args, arg_name)
        if value is not None:
            options[policy_name] = value
    return normalize_policy(preset=args.preset, **options)


def _too_large_report(limit: int, actual: int) -> GraphQLAuditReport:
    finding = GraphQLFinding(
        ERROR["MAX_BYTES"],
        "GraphQL input exceeds max_bytes",
        severity="critical",
        details={"limit": limit, "actual": actual},
    )
    return GraphQLAuditReport(False, (finding,), GraphQLStats(bytes=actual, findings=1))


def _read_source(path: str, max_bytes: int) -> Any:
    if path == "-":
        try:
            return sys.stdin.buffer.read(max_bytes + 1)
        except (AttributeError, OSError, ValueError) as error:
            # Python sets sys.stdin to None when the program starts with a closed standard input.
            raise GqlCageError(ERROR["INVALID_INPUT"], "cannot read standard input") from error
    try:
        size = os.path.getsize(path)
    except OSError as error:
        raise GqlCageError(ERROR["INVALID_INPUT"], "cannot stat input file", {"reason": error.strerror or str(error)})
    if size > max_bytes:
        return _too_large_report(max_bytes, size)
    try:
        with open(path, "rb") as handle:
            return handle.read(max_bytes + 1)
    except OSError as error:
        raise GqlCageError(ERROR["INVALID_INPUT"], "cannot read input file", {"reason": error.strerror or str(error)})


def _emit_json(report: GraphQLAuditReport) -> None:
    clean = _neutralize_json_value(report.to_dict())
    sys.stdout.write(json.dumps(clean, ensure_ascii=True, indent=2, sort_keys=True))
    sys.stdout.write("\n")


def _emit_human(report: GraphQLAuditReport, metrics_only: bool = False) -> None:
    stats = report.stats.to_dict()
    if not metrics_only:
        sys.stdout.write("safe: " + ("true" if report.safe else "false") + "\n")
    sys.stdout.write("metrics:\n")
    for key in sorted(stats):
        sys.stdout.write("  " + key + ": " + str(stats[key]) + "\n")
    if not metrics_only:
        sys.stdout.write("findings:\n")
        for finding in report.findings:
            location = ""
            if finding.line is not None and finding.column is not None:
                location = " at line " + str(finding.line) + ", column " + str(finding.column)
            elif finding.position is not None:
                location = " at position " + str(finding.position)
            sys.stdout.write(
                "  - "
                + neutralize_text(finding.code)
                + " "
                + neutralize_text(finding.message)
                + neutralize_text(location)
                + "\n",
            )
        if not report.findings:
            sys.stdout.write("  none\n")


def _run_command(args: argparse.Namespace) -> int:
    try:
        policy = _policy_from_args(args)
    except GqlCageError as error:
        sys.stderr.write(neutralize_text("pygqlcage: invalid policy: " + error.reason + "\n"))
        return 2

    try:
        source = _read_source(args.source, policy.max_bytes)
    except GqlCageError as error:
        sys.stderr.write(neutralize_text("pygqlcage: " + error.reason + "\n"))
        return 2

    if isinstance(source, GraphQLAuditReport):
        report = source
    else:
        report = audit_graphql(source, policy=policy)

    if args.json:
        _emit_json(report)
    else:
        _emit_human(report, metrics_only=args.command == "metrics")
    return 0 if report.safe else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return _run_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
