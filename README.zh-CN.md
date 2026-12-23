# agent-trace-lint

[English](./README.md) · [中文文档](./README.zh-CN.md) · [在线浏览器审计](https://dengking-lab.github.io/agent-trace-lint/)

**零依赖 AI Agent JSONL 执行轨迹审计器**（纯 Python 3.10+ 标准库实现），内置 CLI、stdio MCP Server、可复用 Agent Skill 与零上传浏览器本地审计页。

## 检测能力（`ATL101`–`ATL105`）

- **`ATL101`（高危）**：工具参数或返回值中出现明文密钥 / Bearer / JWT。
- **`ATL102`（高危）**：外部工具返回结果中夹带间接提示词注入语句。
- **`ATL103`（中危）**：相同参数连续失败重试死循环（默认 ≥ 3 次）。
- **`ATL104`（中危）**：JSON 响应被截断或格式损坏（含 `HTTP 200` 半截 JSON）。
- **`ATL105`（低危）**：单步或总 Token 预算超标，附带 P50/P95 延迟统计。

## 快速开始

```bash
# 审计 JSONL 轨迹（命中高危问题返回退出码 2）
python3 -m agent_trace_lint audit trace.jsonl --fail-on high

# 输出 JUnit XML 接入 CI
python3 -m agent_trace_lint audit trace.jsonl --format junit > trace-report.xml

# 中文 Markdown 报告
python3 -m agent_trace_lint audit trace.jsonl --lang zh

# 启动 stdio MCP Server
python3 -m agent_trace_lint mcp
```

## 许可协议

MIT © 2026 [dengking-lab](https://github.com/dengking-lab)
