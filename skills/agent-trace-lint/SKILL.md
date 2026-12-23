---
name: agent-trace-lint
description: Audit JSONL or JSON AI agent execution traces after runs to catch credential leaks, untrusted output instructions, runaway retry loops, truncated JSON responses, and latency or token spikes.
---

# agent-trace-lint Skill

Inspect structured agent tool-call logs offline and turn post-execution anomalies into CI gates.

## Quick Commands

```bash
python3 -m agent_trace_lint audit trace.jsonl --fail-on high
python3 -m agent_trace_lint audit trace.jsonl --format junit > trace-report.xml
python3 -m agent_trace_lint audit trace.jsonl --format json --max-step-tokens 4000
```

## Review Workflow

1. Run `audit` against exported JSONL traces from autonomous or multi-agent workflows.
2. Remediate any `ATL101` (credential exposure) or `ATL102` (untrusted output instruction) events immediately before replaying logs.
3. Inspect `ATL103` retry loops and `ATL104` truncated JSON responses to cap runaway cost and stabilize tool routers.
