# Sentinel AI

**Autonomous security audit agent** — a multi-agent system that ingests a codebase, runs static analysis, generates proof-of-concept exploits, and produces a remediation pull request, all without human intervention.

Built with the [Anthropic Python SDK](https://github.com/anthropics/anthropic-sdk-python), showcasing agentic loops, sub-agent delegation, structured outputs via forced tool use, and a custom MCP server for sandboxed code execution.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                      Sentinel Orchestrator                        │
│          Coordinates five specialized Claude sub-agents           │
└───────────────────────────┬──────────────────────────────────────┘
                            │
        ┌───────────────────┼────────────────────┐
        │                   │                    │
┌───────▼───────┐  ┌────────▼────────┐  ┌───────▼───────┐
│IngestionAgent │  │ AnalyzerAgent   │  │ ExploitAgent  │
│ Walks repo,   │─▶│ Agentic loop:   │─▶│ Generates PoC │
│ indexes files │  │ finds vulns via │  │ exploits, runs│
│               │  │ tool use        │  │ in sandbox    │
└───────────────┘  └─────────────────┘  └───────┬───────┘
                                                 │
        ┌────────────────────────────────────────┘
        │
┌───────▼──────────┐    ┌──────────────────┐
│RemediationAgent  │    │    PRAgent        │
│ Targeted fixes   │───▶│ GitHub PR with   │
│ per vulnerability│    │ all patches       │
└──────────────────┘    └──────────────────┘

          ┌───────────────────────────────┐
          │  Sentinel MCP Sandbox Server  │
          │  stdio MCP server — exposes   │
          │  execute_python + pattern scan│
          └───────────────────────────────┘
```

## Key AI Patterns Demonstrated

| Pattern | Where |
|---------|-------|
| **Agentic loop (ReAct)** | `BaseAgent._agentic_loop` — Reason → Act → Observe → repeat |
| **Tool use** | Agents call typed tools: `read_file`, `execute_in_sandbox`, `report_fix` |
| **Structured outputs** | Vulnerabilities returned as validated Pydantic models via forced tool calls |
| **Sub-agent delegation** | Orchestrator delegates each phase to a specialized agent |
| **Parallel sub-agents** | Exploit generation runs 3 agents concurrently via `asyncio.gather` |
| **MCP server** | Custom stdio server exposes sandbox to any MCP-compatible client |
| **Code execution sandboxing** | Subprocess isolation with timeout and output capture |

---

## Quickstart

```bash
# 1. Clone and install
git clone https://github.com/engr2243/sentinel-ai
cd sentinel-ai
pip install -e .

# 2. Configure
cp .env.example .env
# Edit .env — at minimum set ANTHROPIC_API_KEY

# 3. Run a security audit
sentinel audit ./path/to/target/repo

# Audit + create a GitHub remediation PR
sentinel audit ./path/to/repo --pr --repo owner/repo-name

# Skip exploit generation (faster / cheaper)
sentinel audit ./path/to/repo --no-exploits

# Save full JSON report
sentinel audit ./path/to/repo -o report.json

# Use a specific model
sentinel audit ./path/to/repo --model claude-sonnet-4-6
```

### Try It on the Bundled Vulnerable App

```bash
sentinel audit tests/fixtures/ --no-exploits
```

---

## How It Works

### Phase 1 — Ingestion

`IngestionAgent` walks the target directory, reading all source files concurrently with `aiofiles`. It skips binaries, compiled files, and large files, detects each file's language, and returns a structured `CodebaseContext`.

### Phase 2 — Static Analysis (Agentic Loop)

`AnalyzerAgent` opens a multi-turn conversation with Claude. It provides the full file listing, then Claude repeatedly calls the `read_file` tool to inspect files at its own discretion. When finished, Claude calls `report_vulnerabilities` — a reporting tool whose schema exactly matches the `Vulnerability` Pydantic model. This **forced tool call** pattern guarantees structured, validated output without hallucinated JSON.

```python
# Simplified agentic loop (sentinel/agents/base.py)
while True:
    response = await client.messages.create(model=..., tools=tools, messages=messages)

    if response.stop_reason == "end_turn":
        return extract_text(response)           # done

    if response.stop_reason == "tool_use":
        results = await execute_all_tools(response)
        messages += [assistant_turn, tool_results]  # feed back → loop
```

### Phase 3 — Exploit Generation (Parallel Sub-Agents)

For each vulnerability, `ExploitAgent` generates a minimal Python PoC, runs it via `execute_in_sandbox`, and calls `report_exploit` with `is_confirmed: true/false`. Exploits execute in a restricted subprocess with a configurable timeout — no network, no persistent state.

### Phase 4 — Remediation

`RemediationAgent` receives all vulnerabilities (and which are confirmed exploitable), reads each affected file, and generates targeted fixes. It calls `report_fix` once per vulnerability, returning the original code, the patched code, and an explanation.

### Phase 5 — PR Creation

`PRAgent` fetches each file from GitHub, applies patches line-by-line, commits the changes to a new branch, and opens a pull request with a full severity table, fix summary, and risk score.

---

## MCP Server

Sentinel ships a stdio MCP server that exposes the sandbox to Claude Desktop or any MCP-compatible client:

```bash
# Start the server
sentinel serve
```

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sentinel-sandbox": {
      "command": "sentinel",
      "args": ["serve"]
    }
  }
}
```

**Available tools:**

| Tool | Description |
|------|-------------|
| `execute_python` | Run Python code in an isolated subprocess with timeout |
| `analyze_code_pattern` | Check code for known vulnerability signatures |

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | **required** | Anthropic API key |
| `SENTINEL_MODEL` | `claude-opus-4-8` | Claude model for all agents |
| `SENTINEL_MAX_TOKENS` | `8096` | Max output tokens per API call |
| `GITHUB_TOKEN` | optional | GitHub PAT (for `--pr`) |
| `GITHUB_REPO` | optional | `owner/repo` for PR target |
| `SANDBOX_TIMEOUT` | `10` | Exploit execution timeout (seconds) |
| `SENTINEL_LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` |

---

## Project Structure

```
sentinel-ai/
├── sentinel/
│   ├── agents/
│   │   ├── base.py           # BaseAgent — core agentic loop implementation
│   │   ├── ingestion.py      # IngestionAgent — reads and indexes codebase
│   │   ├── analyzer.py       # AnalyzerAgent — finds vulnerabilities
│   │   ├── exploit.py        # ExploitAgent — generates + validates PoC exploits
│   │   ├── remediation.py    # RemediationAgent — generates targeted fixes
│   │   └── pr_agent.py       # PRAgent — creates GitHub remediation PR
│   ├── models/
│   │   └── schemas.py        # Pydantic schemas — Vulnerability, ExploitResult, ...
│   ├── tools/
│   │   └── sandbox.py        # SandboxExecutor — subprocess isolation
│   ├── mcp/
│   │   └── sandbox_server.py # stdio MCP server
│   ├── config.py             # Pydantic settings (env-backed)
│   ├── orchestrator.py       # Full pipeline coordinator
│   └── main.py               # Typer CLI
└── tests/
    ├── fixtures/
    │   └── vulnerable_app.py # Flask app with 8 intentional vulnerabilities
    ├── test_schemas.py
    └── test_sandbox.py
```

---

## Sample Output

```
━━━━━━━━━━━━━━━━━━━ Sentinel AI — Security Audit ━━━━━━━━━━━━━━━━━━━
✓ Ingested 12 files                                           [0.4s]
✓ Found 8 vulnerabilities                                    [45.2s]
✓ 6/8 exploits confirmed                                     [98.7s]
✓ Generated 8 fixes                                          [41.3s]
✓ PR created: https://github.com/owner/repo/pull/42          [2.1s]

╭──────────────────────────────────────────────────╮
│ Audit ID:    AUDIT-A3F2B891                       │
│ Risk Score:  9.2/10                               │
│ Duration:    187.7s                               │
╰──────────────────────────────────────────────────╯

Executive Summary
─────────────────
The audit identified 8 security vulnerabilities including 2 critical
injection flaws confirmed exploitable. Immediate remediation is required.

 Vulnerabilities (8)
┌────────────┬──────────┬────────────────────────┬──────────────────┬─────────┐
│ ID         │ Severity │ Title                  │ Location         │ CWE     │
├────────────┼──────────┼────────────────────────┼──────────────────┼─────────┤
│ VULN-1A2B  │ CRITICAL │ SQL Injection          │ app.py:24        │ CWE-89  │
│ VULN-3C4D  │ CRITICAL │ Command Injection      │ app.py:31        │ CWE-78  │
│ VULN-5E6F  │ HIGH     │ Path Traversal         │ app.py:38        │ CWE-22  │
│ VULN-7G8H  │ HIGH     │ Insecure Deserialization│ app.py:45       │ CWE-502 │
│ VULN-9I0J  │ MEDIUM   │ Reflected XSS          │ app.py:52        │ CWE-79  │
│ VULN-AB1C  │ MEDIUM   │ SSRF                   │ app.py:65        │ CWE-918 │
│ VULN-DE2F  │ HIGH     │ Hardcoded Credentials  │ app.py:8         │ CWE-798 │
│ VULN-GH3I  │ MEDIUM   │ IDOR                   │ app.py:58        │ CWE-284 │
└────────────┴──────────┴────────────────────────┴──────────────────┴─────────┘

Exploits: 6/8 confirmed
Fixes Generated: 8
✓ Remediation PR: https://github.com/owner/repo/pull/42
```

---

## License

MIT
