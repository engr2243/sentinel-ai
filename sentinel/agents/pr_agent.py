"""
PRAgent — creates a GitHub pull request with remediation fixes.

Workflow:
  1. Fetch the target branch HEAD SHA
  2. Create a new branch: sentinel/security-fixes-<audit-id>
  3. For each affected file: fetch → apply patches → commit
  4. Open a PR with a structured description
"""
import base64
from typing import Any

import anthropic
import httpx

from sentinel.agents.base import BaseAgent
from sentinel.models.schemas import AuditReport, RemediationFix
from sentinel.utils.logger import get_logger

logger = get_logger(__name__)

_GH_API = "https://api.github.com"


class PRAgent(BaseAgent):
    def __init__(
        self,
        client: anthropic.AsyncAnthropic,
        model: str,
        github_token: str,
        repo: str,
    ) -> None:
        super().__init__(client, model)
        self.repo = repo
        self._headers = {
            "Authorization": f"Bearer {github_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def run(self, report: AuditReport, base_branch: str = "main") -> str:
        """Apply fixes and open a PR. Returns the PR HTML URL."""
        branch = f"sentinel/security-fixes-{report.audit_id.lower()}"
        logger.info(f"[PR Agent] Creating branch {branch} on {self.repo}")

        async with httpx.AsyncClient(base_url=_GH_API, timeout=30) as gh:
            # Get base branch SHA
            ref = await gh.get(
                f"/repos/{self.repo}/git/ref/heads/{base_branch}",
                headers=self._headers,
            )
            ref.raise_for_status()
            base_sha = ref.json()["object"]["sha"]

            # Create feature branch
            create_ref = await gh.post(
                f"/repos/{self.repo}/git/refs",
                headers=self._headers,
                json={"ref": f"refs/heads/{branch}", "sha": base_sha},
            )
            create_ref.raise_for_status()

            # Group fixes by file
            by_file: dict[str, list[RemediationFix]] = {}
            for fix in report.fixes:
                by_file.setdefault(fix.file_path, []).append(fix)

            for file_path, fixes in by_file.items():
                await self._commit_file(gh, file_path, fixes, branch)

            # Open PR
            pr_body = _build_pr_body(report)
            pr_resp = await gh.post(
                f"/repos/{self.repo}/pulls",
                headers=self._headers,
                json={
                    "title": (
                        f"🔒 [Sentinel AI] Security Remediation — "
                        f"{len(report.fixes)} fixes ({report.audit_id})"
                    ),
                    "body": pr_body,
                    "head": branch,
                    "base": base_branch,
                },
            )
            pr_resp.raise_for_status()
            url: str = pr_resp.json()["html_url"]
            logger.info(f"[PR Agent] PR opened: {url}")
            return url

    async def _commit_file(
        self,
        gh: httpx.AsyncClient,
        file_path: str,
        fixes: list[RemediationFix],
        branch: str,
    ) -> None:
        resp = await gh.get(
            f"/repos/{self.repo}/contents/{file_path}",
            headers=self._headers,
            params={"ref": branch},
        )
        if resp.status_code != 200:
            logger.warning(f"[PR Agent] Cannot fetch {file_path} — skipping")
            return

        data: dict[str, Any] = resp.json()
        content = base64.b64decode(data["content"].replace("\n", "")).decode("utf-8")
        file_sha: str = data["sha"]

        # Apply patches from bottom to top so line offsets stay valid
        for fix in sorted(fixes, key=lambda f: f.line_start, reverse=True):
            content = _apply_patch(content, fix)

        commit_resp = await gh.put(
            f"/repos/{self.repo}/contents/{file_path}",
            headers=self._headers,
            json={
                "message": (
                    f"security: fix {', '.join(f.vulnerability_id for f in fixes)} "
                    f"in {file_path}"
                ),
                "content": base64.b64encode(content.encode()).decode(),
                "sha": file_sha,
                "branch": branch,
            },
        )
        commit_resp.raise_for_status()
        logger.info(f"[PR Agent] Committed {file_path}")


def _apply_patch(content: str, fix: RemediationFix) -> str:
    lines = content.splitlines(keepends=True)
    start = fix.line_start - 1
    end = fix.line_end
    replacement = fix.fixed_code
    if not replacement.endswith("\n"):
        replacement += "\n"
    lines[start:end] = [replacement]
    return "".join(lines)


def _build_pr_body(report: AuditReport) -> str:
    severity_counts: dict[str, int] = {}
    for v in report.vulnerabilities:
        severity_counts[v.severity.value] = severity_counts.get(v.severity.value, 0) + 1

    confirmed = sum(1 for e in report.exploits if e.is_confirmed)

    vuln_rows = "\n".join(
        f"| `{v.id}` | {v.severity.value.upper()} | {v.title} "
        f"| `{v.location.file_path}:{v.location.line_start}` | {v.cwe_id or '—'} |"
        for v in report.vulnerabilities
    )

    fix_rows = "\n".join(
        f"| `{f.vulnerability_id}` | `{f.file_path}` | {f.explanation} |"
        for f in report.fixes
    )

    return f"""## 🔒 Sentinel AI — Automated Security Remediation

> **Audit ID:** `{report.audit_id}` · **Risk Score:** {report.risk_score:.1f}/10 · **Files scanned:** {report.total_files_scanned}

### Executive Summary

{report.summary}

**Exploits confirmed:** {confirmed}/{len(report.exploits)}

### Severity Breakdown

| Severity | Count |
|----------|-------|
| 🔴 Critical | {severity_counts.get('critical', 0)} |
| 🟠 High     | {severity_counts.get('high', 0)} |
| 🟡 Medium   | {severity_counts.get('medium', 0)} |
| 🟢 Low      | {severity_counts.get('low', 0)} |

### Vulnerabilities Found

| ID | Severity | Title | Location | CWE |
|----|----------|-------|----------|-----|
{vuln_rows}

### Fixes Applied

| Vulnerability | File | Change |
|---------------|------|--------|
{fix_rows}

---

> ⚠️ **Review required.** Automated fixes address the root cause but should be
> validated by a security engineer before merging. Run your test suite and verify
> that no functionality was broken.

---
*Generated by [Sentinel AI](https://github.com/engr2243/sentinel-ai)*
"""
