"""
Sentinel MCP Sandbox Server

A stdio MCP (Model Context Protocol) server that exposes sandboxed code
execution and pattern-matching tools to any MCP-compatible AI client
(Claude Desktop, custom agents, etc.).

Usage:
  python -m sentinel.mcp.sandbox_server
  # or via CLI:
  sentinel serve
"""
import asyncio
import re

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from sentinel.tools.sandbox import SandboxExecutor
from sentinel.utils.logger import get_logger

logger = get_logger(__name__)

app = Server("sentinel-sandbox")
_executor = SandboxExecutor(timeout=15, max_output_chars=8192)

# Lightweight vulnerability signature patterns for quick triage
_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "python": [
        (r'execute\(["\'].*?%s', "SQL Injection — string formatting inside execute()"),
        (r'execute\(f["\']', "SQL Injection — f-string inside execute()"),
        (r"os\.system\(", "Command Injection — os.system()"),
        (r"subprocess\.(call|run|Popen)\(.*shell\s*=\s*True", "Command Injection — shell=True"),
        (r"\beval\s*\(", "Code Injection — eval()"),
        (r"pickle\.(loads?|load)\(", "Insecure Deserialization — pickle"),
        (r"yaml\.load\([^)]*\)", "Insecure Deserialization — yaml.load() without SafeLoader"),
        (r'open\s*\(\s*[^"\']+request\b', "Path Traversal — user-controlled open()"),
        (r"password\s*=\s*[\"'][^\"']+[\"']", "Hardcoded Credential — password literal"),
        (r"secret\s*=\s*[\"'][^\"']+[\"']", "Hardcoded Credential — secret literal"),
    ],
    "javascript": [
        (r"innerHTML\s*=", "XSS — innerHTML assignment"),
        (r"\beval\s*\(", "Code Injection — eval()"),
        (r"document\.write\s*\(", "XSS — document.write()"),
        (r"dangerouslySetInnerHTML", "XSS — React dangerouslySetInnerHTML"),
        (r'require\s*\(\s*[^"\']+req\b', "Path Traversal — dynamic require()"),
    ],
}


@app.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="execute_python",
            description=(
                "Execute Python code in an isolated subprocess sandbox. "
                "Stdout and stderr are captured and returned. "
                "Execution is subject to a configurable timeout."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python source code to execute"},
                    "timeout": {
                        "type": "integer",
                        "description": "Execution timeout in seconds (default 10, max 30)",
                        "default": 10,
                    },
                },
                "required": ["code"],
            },
        ),
        types.Tool(
            name="analyze_code_pattern",
            description=(
                "Scan a code snippet for known vulnerability signatures using regex patterns. "
                "Returns a list of matched patterns with descriptions, or a clean verdict."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Source code to scan"},
                    "language": {
                        "type": "string",
                        "description": "Language: python | javascript (default: python)",
                        "default": "python",
                    },
                },
                "required": ["code"],
            },
        ),
    ]


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    if name == "execute_python":
        code: str = arguments["code"]
        timeout: int = min(int(arguments.get("timeout", 10)), 30)
        logger.info(f"[MCP] execute_python ({len(code)} chars, timeout={timeout}s)")
        output = await _executor.execute(code, timeout=timeout)
        return [types.TextContent(type="text", text=output)]

    if name == "analyze_code_pattern":
        code = arguments["code"]
        language = arguments.get("language", "python").lower()
        matches = _scan_patterns(code, language)
        result = (
            "\n".join(f"⚠️  {m}" for m in matches)
            if matches
            else "✅ No known vulnerability patterns detected."
        )
        return [types.TextContent(type="text", text=result)]

    return [types.TextContent(type="text", text=f"Unknown tool: {name}")]


def _scan_patterns(code: str, language: str) -> list[str]:
    findings: list[str] = []
    for pattern, description in _PATTERNS.get(language, []):
        if re.search(pattern, code, re.IGNORECASE):
            findings.append(description)
    return findings


async def main() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )


if __name__ == "__main__":
    asyncio.run(main())
