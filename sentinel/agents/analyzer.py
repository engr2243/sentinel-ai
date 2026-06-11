"""
AnalyzerAgent — static security analysis via agentic loop.

Claude iteratively reads source files using the `read_file` tool, then
reports all discovered vulnerabilities by calling `report_vulnerabilities`
with a JSON payload that matches the Vulnerability Pydantic schema exactly.

This "forced tool call" pattern — defining a reporting tool whose schema
mirrors a Pydantic model and instructing Claude to call it — is the
recommended way to get structured, validated output from the Anthropic API.
"""
import json
from typing import Any

import anthropic

from sentinel.agents.base import BaseAgent
from sentinel.models.schemas import (
    CodeLocation,
    CodebaseContext,
    Severity,
    Vulnerability,
    VulnerabilityType,
)
from sentinel.utils.logger import get_logger

logger = get_logger(__name__)

# JSON schema mirrors the Vulnerability Pydantic model.
# Claude must call report_vulnerabilities with data conforming to this schema.
_REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "vulnerabilities": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "type": {"type": "string", "enum": [v.value for v in VulnerabilityType]},
                    "severity": {"type": "string", "enum": [s.value for s in Severity]},
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "file_path": {"type": "string"},
                    "line_start": {"type": "integer"},
                    "line_end": {"type": "integer"},
                    "vulnerable_code": {"type": "string"},
                    "cwe_id": {"type": "string"},
                    "cvss_score": {"type": "number"},
                },
                "required": [
                    "type", "severity", "title", "description",
                    "file_path", "line_start", "line_end", "vulnerable_code",
                ],
            },
        }
    },
    "required": ["vulnerabilities"],
}

_SYSTEM = """You are an expert security researcher and penetration tester with deep knowledge
of OWASP Top 10, the CWE database, and common vulnerability patterns.

Your task: perform a thorough static security analysis of the provided codebase.

Instructions:
1. Use the read_file tool to inspect EVERY file listed in the manifest.
2. Look for ALL vulnerability classes: injection flaws, broken auth, sensitive
   data exposure, IDOR, security misconfiguration, XSS, insecure deserialization,
   path traversal, SSRF, command injection, hardcoded secrets.
3. When you have read all relevant files, call report_vulnerabilities ONCE with
   ALL findings as a single structured payload.
4. Be precise: include exact file path, line numbers, and the vulnerable code snippet.
5. Do not report theoretical issues — only flag code that is concretely vulnerable."""


class AnalyzerAgent(BaseAgent):
    def __init__(self, client: anthropic.AsyncAnthropic, model: str) -> None:
        super().__init__(client, model)
        self._file_index: dict[str, str] = {}
        self._raw_findings: dict[str, Any] = {}

    async def run(self, codebase: CodebaseContext) -> list[Vulnerability]:
        logger.info(f"[Analyzer] Analyzing {codebase.total_files} files")

        self._file_index = {f["path"]: f["content"] for f in codebase.files}

        manifest = "\n".join(
            f"  {f['path']} ({f['language']}, {f['lines']} lines)"
            for f in codebase.files
        )
        dep_summary = (
            "\n".join(
                f"  {d['path']}:\n{d['content'][:400]}"
                for d in codebase.dependency_files
            )
            or "  (none)"
        )

        initial_message = f"""Perform a complete security audit of this codebase.

Repository: {codebase.root_path}
Language breakdown: {json.dumps(codebase.language_breakdown)}

Files to analyze:
{manifest}

Dependency files:
{dep_summary}

Read every file with read_file, then call report_vulnerabilities with all findings."""

        tools: list[dict[str, Any]] = [
            {
                "name": "read_file",
                "description": "Read a source file for security analysis",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string", "description": "Relative path to file"}
                    },
                    "required": ["file_path"],
                },
            },
            {
                "name": "report_vulnerabilities",
                "description": (
                    "Report all discovered vulnerabilities. "
                    "Call this ONCE when analysis of all files is complete."
                ),
                "input_schema": _REPORT_SCHEMA,
            },
        ]

        await self._agentic_loop(
            system=_SYSTEM,
            initial_message=initial_message,
            tools=tools,
            tool_handlers={
                "read_file": self._handle_read_file,
                "report_vulnerabilities": self._handle_report,
            },
        )

        return self._parse_findings()

    async def _handle_read_file(self, file_path: str) -> str:
        content = self._file_index.get(file_path)
        if content is None:
            matches = [k for k in self._file_index if k.endswith(file_path)]
            content = self._file_index[matches[0]] if matches else None
        return content or f"File not found: {file_path}"

    async def _handle_report(self, **kwargs: Any) -> str:
        self._raw_findings = kwargs
        count = len(kwargs.get("vulnerabilities", []))
        logger.info(f"[Analyzer] report_vulnerabilities called with {count} findings")
        return f"Recorded {count} vulnerabilities. Analysis complete."

    def _parse_findings(self) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        for item in self._raw_findings.get("vulnerabilities", []):
            try:
                vulns.append(
                    Vulnerability(
                        type=VulnerabilityType(item["type"]),
                        severity=Severity(item["severity"]),
                        title=item["title"],
                        description=item["description"],
                        location=CodeLocation(
                            file_path=item["file_path"],
                            line_start=item["line_start"],
                            line_end=item["line_end"],
                        ),
                        vulnerable_code=item["vulnerable_code"],
                        cwe_id=item.get("cwe_id"),
                        cvss_score=item.get("cvss_score"),
                    )
                )
            except Exception as exc:
                logger.warning(f"[Analyzer] Skipping malformed finding: {exc} | data={item}")

        logger.info(f"[Analyzer] Parsed {len(vulns)} vulnerabilities")
        return vulns
