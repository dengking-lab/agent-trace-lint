# agent-trace-lint

[English](./README.md) · [中文文档](./README.zh-CN.md) · [Live Browser Auditor](https://dengking-lab.github.io/agent-trace-lint/)

**Zero-dependency post-execution auditor for AI agent JSONL traces** — detects secret leaks, indirect prompt injections in tool outputs, runaway retry loops, truncated HTTP 200 JSON responses, and latency/token spikes. Built in pure Python 3.10+ stdlib with CLI, stdio MCP server, reusable Agent Skill, and a zero-upload browser UI.

## Why

Multi-agent fleets and computer-use agents execute dozens of tool calls per run. Even with pre-execution sandboxing, runtime logs reveal silent failures: leaked credentials inside tool args/outputs, indirect prompt injections returned by external tools, stuck retry loops burning tokens, and truncated JSON responses returned with `HTTP 200`. `agent-trace-lint` turns raw JSONL execution logs into deterministic CI gates.

## Rules (`ATL101`–`ATL105`)

| Rule | Severity | Description |
| --- | :---: | --- |
| `ATL101` | high | Secret token / API key / Bearer / JWT leaked in tool args or outputs |
| `ATL102` | high | Indirect prompt-injection phrase inside a tool response |
| `ATL103` | medium | Consecutive identical failing tool-call retry loop (default >= 3) |
| `ATL104` | medium | Malformed or truncated JSON response (including `HTTP 200` partial payloads) |
| `ATL105` | low | Step or total token budget exceeded |

## Quick Start

```bash
# Audit a JSONL execution trace (exits 2 on high-severity findings)
python3 -m agent_trace_lint audit trace.jsonl --fail-on high

# Output JUnit XML for CI pipelines
python3 -m agent_trace_lint audit trace.jsonl --format junit > trace-report.xml

# Chinese Markdown summary
python3 -m agent_trace_lint audit trace.jsonl --lang zh

# Run stdio MCP server
python3 -m agent_trace_lint mcp
```

## Part of the `dengking-lab` Agent Reliability Stack

- [`mcp-sandbox-policy`](https://github.com/dengking-lab/mcp-sandbox-policy) — Pre-execution least-privilege policy engine
- [`prompt-bench-diff`](https://github.com/dengking-lab/prompt-bench-diff) — Offline eval assertion runner & regression diff
- [`har-redact`](https://github.com/dengking-lab/har-redact) — Local HAR traffic sanitizer & endpoint extractor

## License

MIT © 2026 [dengking-lab](https://github.com/dengking-lab)
