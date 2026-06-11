"""
Orchestrator — coordinates the full five-phase security audit pipeline.

Phases:
  1. Ingestion   — read and index the codebase
  2. Analysis    — agentic static analysis → structured vulnerability list
  3. Exploitation— parallel PoC generation + sandbox validation
  4. Remediation — targeted security fixes per vulnerability
  5. PR Creation — automated GitHub pull request (optional)

Each phase is delegated to a specialised sub-agent. The orchestrator handles
progress display, timing, and assembles the final AuditReport.
"""
import time
from typing import Optional

import anthropic
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from sentinel.agents.exploit import ExploitAgent
from sentinel.agents.ingestion import IngestionAgent
from sentinel.agents.analyzer import AnalyzerAgent
from sentinel.agents.pr_agent import PRAgent
from sentinel.agents.remediation import RemediationAgent
from sentinel.config import Settings
from sentinel.models.schemas import AuditReport
from sentinel.tools.sandbox import SandboxExecutor
from sentinel.utils.logger import get_logger

logger = get_logger(__name__)
console = Console()


class Orchestrator:
    """
    Top-level coordinator for the Sentinel AI pipeline.

    Instantiates and invokes five sub-agents in sequence, passing outputs
    from each phase as inputs to the next. All agents share a single
    AsyncAnthropic client and a SandboxExecutor instance.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)
        self.sandbox = SandboxExecutor(timeout=settings.sandbox_timeout)

        self.ingestion = IngestionAgent(self.client, settings.model)
        self.analyzer = AnalyzerAgent(self.client, settings.model)
        self.exploit = ExploitAgent(self.client, settings.model, self.sandbox)
        self.remediation = RemediationAgent(self.client, settings.model)

    async def run(
        self,
        repo_path: str,
        create_pr: bool = False,
        github_repo: Optional[str] = None,
        skip_exploits: bool = False,
    ) -> AuditReport:
        start = time.monotonic()
        console.rule("[bold red]Sentinel AI — Security Audit[/bold red]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:

            # ── Phase 1: Ingestion ─────────────────────────────────────────
            t = progress.add_task("[cyan]Phase 1 — Ingesting codebase...", total=None)
            codebase = await self.ingestion.run(repo_path)
            progress.update(
                t, description=f"[green]✓ Phase 1 — Ingested {codebase.total_files} files"
            )
            progress.stop_task(t)

            # ── Phase 2: Static Analysis ───────────────────────────────────
            t = progress.add_task("[cyan]Phase 2 — Running static analysis...", total=None)
            vulnerabilities = await self.analyzer.run(codebase)
            progress.update(
                t,
                description=f"[green]✓ Phase 2 — Found {len(vulnerabilities)} vulnerabilities",
            )
            progress.stop_task(t)

            # ── Phase 3: Exploit Generation ────────────────────────────────
            exploits = []
            if skip_exploits or not vulnerabilities:
                t = progress.add_task("[dim]Phase 3 — Exploit generation skipped", total=1)
                progress.update(t, completed=1)
            else:
                t = progress.add_task(
                    f"[cyan]Phase 3 — Generating PoC exploits ({len(vulnerabilities)})...",
                    total=None,
                )
                exploits = await self.exploit.run_batch(vulnerabilities, codebase)
                confirmed = sum(1 for e in exploits if e.is_confirmed)
                progress.update(
                    t,
                    description=f"[green]✓ Phase 3 — {confirmed}/{len(exploits)} confirmed",
                )
                progress.stop_task(t)

            # ── Phase 4: Remediation ───────────────────────────────────────
            fixes = []
            if not vulnerabilities:
                t = progress.add_task("[dim]Phase 4 — Nothing to fix", total=1)
                progress.update(t, completed=1)
            else:
                t = progress.add_task(
                    "[cyan]Phase 4 — Generating remediation fixes...", total=None
                )
                fixes = await self.remediation.run(vulnerabilities, exploits, codebase)
                progress.update(
                    t, description=f"[green]✓ Phase 4 — Generated {len(fixes)} fixes"
                )
                progress.stop_task(t)

            # ── Phase 5: PR Creation ───────────────────────────────────────
            pr_url: Optional[str] = None
            if create_pr and fixes and github_repo:
                t = progress.add_task("[cyan]Phase 5 — Creating remediation PR...", total=None)
                draft_report = AuditReport(
                    target_path=repo_path,
                    total_files_scanned=codebase.total_files,
                    vulnerabilities=vulnerabilities,
                    exploits=exploits,
                    fixes=fixes,
                )
                pr_agent = PRAgent(
                    self.client,
                    self.settings.model,
                    github_token=self.settings.github_token,
                    repo=github_repo,
                )
                pr_url = await pr_agent.run(draft_report)
                progress.update(t, description=f"[green]✓ Phase 5 — PR: {pr_url}")
                progress.stop_task(t)
            else:
                t = progress.add_task("[dim]Phase 5 — PR creation skipped", total=1)
                progress.update(t, completed=1)

        duration = time.monotonic() - start
        summary = await self._summarise(vulnerabilities, exploits, fixes)
        risk_score = _risk_score(vulnerabilities)

        return AuditReport(
            target_path=repo_path,
            total_files_scanned=codebase.total_files,
            vulnerabilities=vulnerabilities,
            exploits=exploits,
            fixes=fixes,
            summary=summary,
            risk_score=risk_score,
            pr_url=pr_url,
            duration_seconds=round(duration, 1),
        )

    async def _summarise(self, vulnerabilities, exploits, fixes) -> str:
        if not vulnerabilities:
            return "No security vulnerabilities were detected in this codebase."

        counts: dict[str, int] = {}
        for v in vulnerabilities:
            counts[v.severity.value] = counts.get(v.severity.value, 0) + 1
        confirmed = sum(1 for e in exploits if e.is_confirmed)

        response = await self.client.messages.create(
            model=self.settings.model,
            max_tokens=256,
            messages=[
                {
                    "role": "user",
                    "content": (
                        f"Write a 2-sentence executive summary for a security audit:\n"
                        f"- {len(vulnerabilities)} vulnerabilities: {counts}\n"
                        f"- {confirmed}/{len(exploits)} exploits confirmed\n"
                        f"- {len(fixes)} automated fixes generated\n"
                        "Be concise and risk-focused."
                    ),
                }
            ],
        )
        return response.content[0].text


def _risk_score(vulnerabilities: list) -> float:
    if not vulnerabilities:
        return 0.0
    weights = {"critical": 10.0, "high": 7.0, "medium": 4.0, "low": 1.5, "info": 0.3}
    total = sum(weights.get(v.severity.value, 1.0) for v in vulnerabilities)
    score = min(total / max(len(vulnerabilities), 1) * 1.5, 10.0)
    return round(score, 1)
