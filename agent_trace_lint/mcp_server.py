"""Zero-dependency stdio MCP server for agent-trace-lint."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .core import audit_events, detect_retry_loops

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_trace_events",
        "description": "Audit structured AI agent tool-call trace events for credential leaks, untrusted output instructions, retry loops, truncated JSON, and token spikes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "events": {"type": "array", "items": {"type": "object"}},
                "max_step_tokens": {"type": "integer", "default": 8000},
                "max_total_tokens": {"type": "integer", "default": 50000},
            },
            "required": ["events"],
        },
    },
    {
        "name": "summarize_trace_metrics",
        "description": "Compute event counts, P50/P95 latency, tool histogram, and total token usage from an agent trace array.",
        "inputSchema": {"type": "object", "properties": {"events": {"type": "array", "items": {"type": "object"}}}, "required": ["events"]},
    },
    {
        "name": "detect_retry_loops",
        "description": "Identify consecutive identical failing tool calls in an agent trace array.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "events": {"type": "array", "items": {"type": "object"}},
                "min_repeats": {"type": "integer", "default": 3},
            },
            "required": ["events"],
        },
    },
]


def _text_res(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": {"name": "agent-trace-lint", "version": __version__}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if name == "audit_trace_events":
                rep = audit_events(list(args["events"]), max_step_tokens=int(args.get("max_step_tokens", 8000)), max_total_tokens=int(args.get("max_total_tokens", 50000)))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(rep.to_dict(), indent=2))}
            if name == "summarize_trace_metrics":
                rep = audit_events(list(args["events"]))
                summary = {"event_count": rep.event_count, "total_tokens": rep.total_tokens, "p50_latency_ms": rep.p50_latency_ms, "p95_latency_ms": rep.p95_latency_ms, "tool_counts": rep.tool_counts}
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(summary, indent=2))}
            if name == "detect_retry_loops":
                loops = detect_retry_loops(list(args["events"]), min_repeats=int(args.get("min_repeats", 3)))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(loops, indent=2))}
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(f"Unknown tool: {name}", is_error=True)}
        except (KeyError, ValueError, TypeError) as exc:
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(str(exc), is_error=True)}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        if isinstance(msg, dict):
            resp = handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    return 0
