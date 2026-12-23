"""CLI for agent-trace-lint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import SEVERITY_RANK, audit_events, parse_trace_text, render_junit, render_markdown
from .mcp_server import serve_stdio


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-trace-lint", description="Zero-dependency auditor for AI agent JSONL execution traces.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("audit", help="Audit a JSONL or JSON array agent execution trace.")
    sc.add_argument("file", help="Path to trace file (.jsonl or .json), or '-' for stdin.")
    sc.add_argument("--format", choices=["markdown", "json", "junit"], default="markdown")
    sc.add_argument("--lang", choices=["en", "zh"], default="en")
    sc.add_argument("--max-step-tokens", type=int, default=8000)
    sc.add_argument("--max-total-tokens", type=int, default=50000)
    sc.add_argument("--loop-threshold", type=int, default=3)
    sc.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="high")

    sub.add_parser("mcp", help="Run stdio MCP server.")
    args = parser.parse_args(argv)

    try:
        if args.command == "mcp":
            return serve_stdio()
        raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="replace")
        events = parse_trace_text(raw)
        rep = audit_events(
            events,
            max_step_tokens=args.max_step_tokens,
            max_total_tokens=args.max_total_tokens,
            loop_threshold=args.loop_threshold,
        )
        if args.format == "json":
            sys.stdout.write(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False) + "\n")
        elif args.format == "junit":
            sys.stdout.write(render_junit(rep))
        else:
            sys.stdout.write(render_markdown(rep, lang=args.lang))
        if args.fail_on != "none" and SEVERITY_RANK[rep.max_severity] >= SEVERITY_RANK[args.fail_on]:
            return 2
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
