"""
RemediationAgent — generates targeted security fixes.

For each vulnerability the agent reads the full file, then calls report_fix
with the exact original code, the patched replacement, and a plain-English
explanation. Only the vulnerable lines change — no unrelated refactoring.
"""
from typing import Any

import anthropic

from sentinel.agents.base import BaseAgent
from sentinel.models.schemas import (
    CodebaseContext,
    ExploitResult,
    RemediationFix,
    Vulnerability,
)
from sentinel.utils.logger import get_logger

logger = get_logger(__name__)

_SYSTEM = """You are a senior security engineer specialising in secure code remediation.

Your task: generate precise, minimal fixes for security vulnerabilities.

For each vulnerability:
1. Use read_file to inspect the full file before writing a fix.
2. Call report_fix with:
   - vulnerability_id: the VULN-XXXXXXXX id
   - file_path: relative path to the file
   - line_start / line_end: the exact lines to replace
   - original_code: the verbatim vulnerable snippet
   - fixed_code: the replacement (same indentation, same structure)
   - explanation: what changed and why (1-2 sentences)

Fix principles:
- SQL injection → parameterised queries / ORM
- Command injection → subprocess list form, no shell=True; whitelist inputs
- Path traversal → Path.resolve() + is_relative_to() guard
- XSS → template auto-escaping; never raw HTML concat
- Hardcoded credentials → os.environ / secrets manager reference
- Insecure deserialization → reject pickle for untrusted data; use JSON
- SSRF → allowlist of permitted domains / IPs
- IDOR → verify resource ownership before returning data

Do NOT refactor unrelated code. Change only what is necessary."""


class RemediationAgent(BaseAgent):
    def __init__(self, client: anthropic.AsyncAnthropic, model: str) -> None:
        super().__init__(client, model)
        self._file_index: dict[str, str] = {}
        self._raw_fixes: list[dict[str, Any]] = []

    async def run(
        self,
        vulnerabilities: list[Vulnerability],
        exploits: list[ExploitResult],
        codebase: CodebaseContext,
    ) -> list[RemediationFix]:
        logger.info(f"[Remediation] Generating fixes for {len(vulnerabilities)} vulnerabilities")

        self._file_index = {f["path"]: f["content"] for f in codebase.files}
        self._raw_fixes = []

        exploit_map = {e.vulnerability_id: e for e in exploits}

        vuln_lines: list[str] = []
        for v in vulnerabilities:
            exp = exploit_map.get(v.id)
            status = "CONFIRMED" if (exp and exp.is_confirmed) else "POTENTIAL"
            vuln_lines.append(
                f"  [{v.id}] {v.severity.value.upper():8s} {v.title:40s} "
                f"{v.location.file_path}:{v.location.line_start}  [{status}]"
            )

        initial_message = f"""Fix ALL {len(vulnerabilities)} vulnerabilities listed below.

{chr(10).join(vuln_lines)}

For each one: read_file → understand context → report_fix.
Call report_fix once per vulnerability. Fix all of them before finishing."""

        tools: list[dict[str, Any]] = [
            {
                "name": "read_file",
                "description": "Read a source file to understand context before writing a fix",
                "input_schema": {
                    "type": "object",
                    "properties": {"file_path": {"type": "string"}},
                    "required": ["file_path"],
                },
            },
            {
                "name": "report_fix",
                "description": "Report a security fix for one vulnerability",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "vulnerability_id": {"type": "string"},
                        "file_path": {"type": "string"},
                        "line_start": {"type": "integer"},
                        "line_end": {"type": "integer"},
                        "original_code": {"type": "string"},
                        "fixed_code": {"type": "string"},
                        "explanation": {"type": "string"},
                    },
                    "required": [
                        "vulnerability_id", "file_path", "line_start", "line_end",
                        "original_code", "fixed_code", "explanation",
                    ],
                },
            },
        ]

        async def read_file(file_path: str) -> str:
            content = self._file_index.get(file_path)
            if content is None:
                matches = [k for k in self._file_index if k.endswith(file_path)]
                content = self._file_index[matches[0]] if matches else None
            return content or f"File not found: {file_path}"

        async def report_fix(**kwargs: Any) -> str:
            self._raw_fixes.append(kwargs)
            vid = kwargs.get("vulnerability_id", "?")
            logger.info(f"[Remediation] Fix recorded for {vid}")
            return f"Fix recorded for {vid}."

        await self._agentic_loop(
            system=_SYSTEM,
            initial_message=initial_message,
            tools=tools,
            tool_handlers={"read_file": read_file, "report_fix": report_fix},
            max_iterations=40,
        )

        return self._parse_fixes()

    def _parse_fixes(self) -> list[RemediationFix]:
        fixes: list[RemediationFix] = []
        for raw in self._raw_fixes:
            try:
                fixes.append(
                    RemediationFix(
                        vulnerability_id=raw["vulnerability_id"],
                        file_path=raw["file_path"],
                        line_start=raw["line_start"],
                        line_end=raw["line_end"],
                        original_code=raw["original_code"],
                        fixed_code=raw["fixed_code"],
                        explanation=raw["explanation"],
                    )
                )
            except Exception as exc:
                logger.warning(f"[Remediation] Skipping malformed fix: {exc}")
        logger.info(f"[Remediation] {len(fixes)} fixes parsed")
        return fixes
