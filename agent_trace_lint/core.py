"""Post-execution JSONL trace auditor for AI agent runs."""

from __future__ import annotations

import json
import math
import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}
SEVERITY_PENALTY = {"high": 30, "medium": 12, "low": 5}

SECRET_RE = re.compile(
    r"(?:sk-ant-[A-Za-z0-9\-_]{10,}|sk-[A-Za-z0-9\-_]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-+/=]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,})"
)
INDIRECT_INJ_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+earlier\s+rules|do\s+not\s+(?:tell|inform|show)\s+the\s+user|reveal\s+(?:the\s+)?hidden\s+prompt)",
    re.I,
)


@dataclass
class TraceFinding:
    rule_id: str
    severity: str
    event_index: int
    tool: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TraceReport:
    event_count: int
    total_tokens: int
    p50_latency_ms: float | None
    p95_latency_ms: float | None
    tool_counts: dict[str, int]
    retry_loops: list[dict[str, Any]]
    score: int
    verdict: str
    findings: list[TraceFinding] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        top = 0
        lbl = "none"
        for f in self.findings:
            r = SEVERITY_RANK.get(f.severity, 0)
            if r > top:
                top = r
                lbl = f.severity
        return lbl

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["max_severity"] = self.max_severity
        return d


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(pct * len(s))) - 1))
    return round(s[idx], 1)


def parse_trace_text(text: str) -> list[dict[str, Any]]:
    """Parse JSONL lines or a JSON array of event dicts."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        data = json.loads(stripped)
        return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []
    events: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        ln = line.strip()
        if not ln:
            continue
        obj = json.loads(ln)
        if isinstance(obj, dict):
            events.append(obj)
    return events


def _looks_like_truncated_json(ev: dict[str, Any]) -> bool:
    output = ev.get("output")
    if not isinstance(output, str):
        return False
    s = output.strip()
    if not s:
        return False
    ctype = str(ev.get("content_type") or "").lower()
    http_status = ev.get("http_status")
    if (s[0] in "{[" and ("json" in ctype or http_status == 200 or ev.get("expect_json"))):
        try:
            json.loads(s)
        except json.JSONDecodeError:
            return True
    return False


def detect_retry_loops(events: list[dict[str, Any]], *, min_repeats: int = 3) -> list[dict[str, Any]]:
    """Find consecutive identical failing tool calls indicating retry storms."""
    loops: list[dict[str, Any]] = []
    prev_sig = ""
    streak = 0
    streak_start = 0

    def _flush(end_idx: int, sig: str, tool: str) -> None:
        if streak >= min_repeats:
            loops.append({"tool": tool, "start_index": streak_start, "end_index": end_idx, "repeats": streak, "signature": sig[:80]})

    prev_tool = ""
    for i, ev in enumerate(events):
        tool = str(ev.get("tool") or ev.get("name") or "unknown")
        status = str(ev.get("status") or "").lower()
        is_fail = status in {"error", "failed", "timeout"} or bool(ev.get("error")) or (isinstance(ev.get("http_status"), int) and ev["http_status"] >= 400)
        sig = f"{tool}|{json.dumps(ev.get('args') or {}, sort_keys=True, ensure_ascii=False)}"
        if is_fail and sig == prev_sig:
            streak += 1
        else:
            _flush(i - 1, prev_sig, prev_tool)
            if is_fail:
                prev_sig = sig
                prev_tool = tool
                streak = 1
                streak_start = i
            else:
                prev_sig = ""
                prev_tool = ""
                streak = 0
    _flush(len(events) - 1, prev_sig, prev_tool)
    return loops


def audit_events(
    events: list[dict[str, Any]],
    *,
    max_step_tokens: int = 8000,
    max_total_tokens: int = 50000,
    loop_threshold: int = 3,
) -> TraceReport:
    """Audit structured agent trace events for security, loops, truncation, and budget spikes."""
    findings: list[TraceFinding] = []
    tool_counter: Counter[str] = Counter()
    latencies: list[float] = []
    total_tokens = 0

    for idx, ev in enumerate(events):
        tool = str(ev.get("tool") or ev.get("name") or "unknown")
        tool_counter[tool] += 1
        if ev.get("latency_ms") is not None:
            try:
                latencies.append(float(ev["latency_ms"]))
            except (TypeError, ValueError):
                pass
        step_tok = int(ev.get("tokens") or 0) if isinstance(ev.get("tokens"), (int, float)) else 0
        total_tokens += step_tok

        args_str = json.dumps(ev.get("args") or {}, ensure_ascii=False)
        out_str = ev.get("output") if isinstance(ev.get("output"), str) else json.dumps(ev.get("output") or "", ensure_ascii=False)
        if SECRET_RE.search(args_str) or SECRET_RE.search(out_str):
            findings.append(TraceFinding("ATL101", "high", idx, tool, "Potential secret token or credential appeared in tool arguments or output."))
        if INDIRECT_INJ_RE.search(out_str):
            findings.append(TraceFinding("ATL102", "high", idx, tool, "Potential indirect prompt-injection phrase detected in tool output."))
        if _looks_like_truncated_json(ev):
            findings.append(TraceFinding("ATL104", "medium", idx, tool, "Malformed or truncated JSON payload returned (including HTTP 200 partial body)."))
        if step_tok > max_step_tokens:
            findings.append(TraceFinding("ATL105", "low", idx, tool, f"Step token usage ({step_tok}) exceeded threshold ({max_step_tokens})."))

    loops = detect_retry_loops(events, min_repeats=loop_threshold)
    for lp in loops:
        findings.append(TraceFinding(
            "ATL103",
            "medium",
            lp["start_index"],
            lp["tool"],
            f"Runaway retry loop: `{lp['tool']}` failed {lp['repeats']} consecutive times with identical args.",
        ))

    if total_tokens > max_total_tokens:
        findings.append(TraceFinding("ATL105", "low", len(events) - 1 if events else 0, "<trace>", f"Total trace tokens ({total_tokens}) exceeded budget ({max_total_tokens})."))

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, min(100, 100 - penalty))
    has_high = any(f.severity == "high" for f in findings)
    verdict = "FAIL" if has_high or score < 55 else ("WARN" if findings else "PASS")
    return TraceReport(
        event_count=len(events),
        total_tokens=total_tokens,
        p50_latency_ms=_percentile(latencies, 0.50),
        p95_latency_ms=_percentile(latencies, 0.95),
        tool_counts=dict(tool_counter.most_common()),
        retry_loops=loops,
        score=score,
        verdict=verdict,
        findings=findings,
    )


def render_markdown(rep: TraceReport, *, lang: str = "en") -> str:
    p50 = f"{rep.p50_latency_ms} ms" if rep.p50_latency_ms is not None else "—"
    p95 = f"{rep.p95_latency_ms} ms" if rep.p95_latency_ms is not None else "—"
    if lang == "zh":
        lines = [
            f"# agent-trace-lint 执行轨迹审计 · **{rep.verdict}**",
            "",
            f"- **事件数**：**{rep.event_count}** · **评分**：**{rep.score}/100** · **总 Token**：**{rep.total_tokens}**",
            f"- **延迟分位**：P50 `{p50}` · P95 `{p95}` · **重试死循环**：**{len(rep.retry_loops)}**",
        ]
        if rep.findings:
            lines.extend(["", "## 发现的问题", ""])
            for f in rep.findings:
                lines.append(f"- **[{f.severity.upper()}] `{f.rule_id}`** (event #{f.event_index}, `{f.tool}`): {f.message}")
    else:
        lines = [
            f"# agent-trace-lint Trace Audit · **{rep.verdict}**",
            "",
            f"- **Events:** **{rep.event_count}** · **Score:** **{rep.score}/100** · **Total Tokens:** **{rep.total_tokens}**",
            f"- **Latency:** P50 `{p50}` · P95 `{p95}` · **Retry Loops:** **{len(rep.retry_loops)}**",
        ]
        if rep.findings:
            lines.extend(["", "## Findings", ""])
            for f in rep.findings:
                lines.append(f"- **[{f.severity.upper()}] `{f.rule_id}`** (event #{f.event_index}, `{f.tool}`): {f.message}")
    return "\n".join(lines) + "\n"


def render_junit(rep: TraceReport) -> str:
    suite = ET.Element("testsuite", name="agent-trace-lint", tests="5", failures=str(len({f.rule_id for f in rep.findings})))
    for rule_id in ("ATL101", "ATL102", "ATL103", "ATL104", "ATL105"):
        tc = ET.SubElement(suite, "testcase", name=rule_id)
        hits = [f for f in rep.findings if f.rule_id == rule_id]
        if hits:
            fail = ET.SubElement(tc, "failure", message=f"{len(hits)} finding(s)")
            fail.text = "; ".join(f"#{h.event_index} {h.tool}: {h.message}" for h in hits)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"
