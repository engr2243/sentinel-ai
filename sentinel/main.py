"""
Sentinel AI — CLI entry point.

Commands:
  sentinel audit <path>   Run a full security audit
  sentinel serve          Start the MCP sandbox server
"""
import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel.config import Settings
from sentinel.models.schemas import AuditReport
from sentinel.orchestrator import Orchestrator

app = typer.Typer(
    name="sentinel",
    help="Autonomous security audit agent powered by Claude AI.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


@app.command()
def audit(
    target: str = typer.Argument(..., help="Path to the repository or directory to audit"),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write full JSON report to this file"
    ),
    create_pr: bool = typer.Option(
        False, "--pr", help="Create a GitHub remediation pull request"
    ),
    github_repo: Optional[str] = typer.Option(
        None, "--repo", help="GitHub repo for PR (format: owner/repo)"
    ),
    skip_exploits: bool = typer.Option(
        False, "--no-exploits", help="Skip exploit generation phase (faster)"
    ),
    model: Optional[str] = typer.Option(
        None, "--model", "-m", help="Override the Claude model (e.g. claude-sonnet-4-6)"
    ),
) -> None:
    """Run a complete autonomous security audit on a codebase."""
    settings = Settings()
    if model:
        settings.sentinel_model = model

    if not settings.anthropic_api_key:
        console.print("[red]Error: ANTHROPIC_API_KEY is not set.[/red]")
        console.print("Set it in .env or export it before running sentinel.")
        raise typer.Exit(1)

    report = asyncio.run(
        _run_audit(settings, target, create_pr, github_repo, skip_exploits)
    )

    _print_report(report)

    if output:
        output.write_text(report.model_dump_json(indent=2))
        console.print(f"\n[dim]Full report saved to {output}[/dim]")


@app.command()
def serve() -> None:
    """Start the Sentinel MCP sandbox server (stdio transport)."""
    from sentinel.mcp.sandbox_server import main as mcp_main

    console.print("[cyan]Starting Sentinel MCP Sandbox Server...[/cyan]")
    console.print("[dim]Listening on stdio. Connect via Claude Desktop or any MCP client.[/dim]")
    asyncio.run(mcp_main())


async def _run_audit(
    settings: Settings,
    target: str,
    create_pr: bool,
    github_repo: Optional[str],
    skip_exploits: bool,
) -> AuditReport:
    return await Orchestrator(settings).run(
        repo_path=target,
        create_pr=create_pr,
        github_repo=github_repo,
        skip_exploits=skip_exploits,
    )


def _print_report(report: AuditReport) -> None:
    risk_color = (
        "red" if report.risk_score >= 7
        else "yellow" if report.risk_score >= 4
        else "green"
    )

    console.print()
    console.print(
        Panel.fit(
            f"[bold]Audit ID:[/bold]     {report.audit_id}\n"
            f"[bold]Target:[/bold]       {report.target_path}\n"
            f"[bold]Files scanned:[/bold] {report.total_files_scanned}\n"
            f"[bold]Risk Score:[/bold]   [{risk_color}]{report.risk_score}/10[/]\n"
            f"[bold]Duration:[/bold]     {report.duration_seconds}s",
            title="[bold red]Sentinel AI — Audit Report[/bold red]",
            border_style="red",
        )
    )

    if report.summary:
        console.print(
            Panel(report.summary, title="Executive Summary", border_style="blue")
        )

    if report.vulnerabilities:
        sev_color = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "green",
            "info": "dim",
        }
        tbl = Table(
            title=f"Vulnerabilities ({len(report.vulnerabilities)})",
            show_lines=True,
        )
        tbl.add_column("ID", style="dim", no_wrap=True)
        tbl.add_column("Severity", no_wrap=True)
        tbl.add_column("Title")
        tbl.add_column("Location", style="dim")
        tbl.add_column("CWE", style="dim", no_wrap=True)

        for v in report.vulnerabilities:
            c = sev_color.get(v.severity.value, "white")
            tbl.add_row(
                v.id,
                f"[{c}]{v.severity.value.upper()}[/]",
                v.title,
                f"{v.location.file_path}:{v.location.line_start}",
                v.cwe_id or "—",
            )
        console.print(tbl)
    else:
        console.print("\n[green]✓ No vulnerabilities found.[/green]")

    if report.exploits:
        confirmed = sum(1 for e in report.exploits if e.is_confirmed)
        console.print(f"\n[bold]Exploits:[/bold] {confirmed}/{len(report.exploits)} confirmed")

    if report.fixes:
        console.print(f"[bold]Fixes generated:[/bold] {len(report.fixes)}")

    if report.pr_url:
        console.print(f"\n[green bold]✓ Remediation PR: {report.pr_url}[/green bold]")


if __name__ == "__main__":
    app()
