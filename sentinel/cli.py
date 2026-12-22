"""Rich CLI entrypoint for Sentinel (`sentinel` / `python -m sentinel`)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

import typer
import uvicorn
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from fixtures.dojo_app import create_dojo_app
from sentinel import __version__
from sentinel.config import get_settings
from sentinel.evaluation import run_full_evaluation
from sentinel.models import ScopeConfig
from sentinel.pipeline import SentinelPipeline
from sentinel.reporting import (
    compare_scans,
    export_html_report,
    export_json_report,
    export_markdown_report,
    export_sarif_report,
)
from sentinel.storage import DatabaseManager, ScanRepository, test_database_connection

app = typer.Typer(
    name="sentinel",
    help="Sentinel — AI-Powered Website Security Assessment Agent",
    no_args_is_help=True,
)
console = Console()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Host interface to bind."),
    port: int = typer.Option(8080, help="Port to listen on."),
    reload: bool = typer.Option(False, help="Enable auto-reload for development."),
) -> None:
    """Launch the Sentinel Command Center Web Dashboard & REST/SSE API."""
    console.print(
        Panel.fit(
            f"[bold cyan]Sentinel v{__version__}[/bold cyan] — Command Center\n"
            f"Dashboard & API: [bold green]http://{host}:{port}[/bold green]\n"
            f"API Docs: [dim]http://{host}:{port}/docs[/dim]",
            border_style="cyan",
        )
    )
    uvicorn.run("sentinel.app.api:app", host=host, port=port, reload=reload)


@app.command()
def streamlit(
    port: int = typer.Option(8501, help="Streamlit port."),
) -> None:
    """Launch the companion Streamlit dashboard (Synopsis Slide 7 / Week 5 UI)."""
    script = Path(__file__).resolve().parent / "app" / "streamlit_app.py"
    console.print(f"[cyan]Starting Sentinel Streamlit dashboard on http://127.0.0.1:{port}[/cyan]")
    subprocess.run([sys.executable, "-m", "streamlit", "run", str(script), "--server.port", str(port)], check=False)


@app.command()
def dojo(
    mode: str = typer.Option("vulnerable", help="Initial Dojo mode: vulnerable | remediated"),
    port: int = typer.Option(8099, help="Port for Sentinel Dojo local test target."),
) -> None:
    """Run Sentinel Dojo (controlled local vulnerable/remediated test application)."""
    console.print(
        Panel.fit(
            f"[bold yellow]Sentinel Dojo[/bold yellow] (Controlled Local Target)\n"
            f"Mode: [bold]{mode}[/bold] | URL: [green]http://127.0.0.1:{port}/[/green]",
            border_style="yellow",
        )
    )
    uvicorn.run(create_dojo_app(mode), host="127.0.0.1", port=port)


@app.command()
def scan(
    target: str = typer.Option(..., "--target", "-t", help="Authorized target URL (http/https)."),
    authorized: bool = typer.Option(False, "--authorized", help="Confirm written authorization exists."),
    allow_localhost: bool = typer.Option(False, "--allow-localhost", help="Permit local test targets."),
    profile: str = typer.Option("passive_standard", "--profile", "-p", help="Safe scan profile name."),
    scope_file: Path | None = typer.Option(None, "--scope-file", help="Optional YAML scope config file."),
    output_dir: Path | None = typer.Option(None, "--output-dir", "-o", help="Export JSON + HTML reports here."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Run deterministic rules-only baseline."),
) -> None:
    """Run an authorized non-destructive assessment from the command line."""
    if scope_file and scope_file.exists():
        raw = yaml.safe_load(scope_file.read_text(encoding="utf-8")) or {}
        scope = ScopeConfig(**raw)
        if authorized:
            scope.written_authorization_confirmed = True
    else:
        host = (urlparse(target).hostname or "").lower()
        scope = ScopeConfig(
            target_url=target,
            allowed_domains=[host] if host else [],
            allow_localhost=allow_localhost,
            profile=profile,
            written_authorization_confirmed=authorized,
            enable_ai_triage=not no_ai,
        )

    if not scope.written_authorization_confirmed:
        console.print("[bold red]BLOCKED:[/bold red] Pass --authorized to confirm explicit written authorization.")
        raise typer.Exit(code=2)

    repo = ScanRepository(DatabaseManager())
    pipeline = SentinelPipeline()
    with console.status(f"[cyan]Assessing {scope.target_url} under ScopeGuard...[/cyan]"):
        result = asyncio.run(pipeline.run(scope))
        repo.save_scan(result)

    table = Table(title=f"Sentinel Assessment — {result.scan_id} (Grade {result.summary.grade}, {result.summary.security_score}/100)")
    table.add_column("ID", style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Check")
    table.add_column("Title")
    table.add_column("Confidence")
    for f in result.findings[:25]:
        table.add_row(f.finding_id, f.severity.value.upper(), f.check_id, f.title[:65], f"{int(f.confidence * 100)}%")
    console.print(table)
    console.print(f"[green]Executive Summary:[/green] {result.summary.executive_summary}")

    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / f"{result.scan_id}.json").write_text(export_json_report(result), encoding="utf-8")
        (output_dir / f"{result.scan_id}.html").write_text(export_html_report(result), encoding="utf-8")
        (output_dir / f"{result.scan_id}.sarif.json").write_text(export_sarif_report(result), encoding="utf-8")
        (output_dir / f"{result.scan_id}.md").write_text(export_markdown_report(result), encoding="utf-8")
        console.print(f"[cyan]Exported JSON, HTML, SARIF, and Markdown reports to {output_dir}[/cyan]")


@app.command()
def evaluate(
    output_json: Path | None = typer.Option(None, "--output-json", help="Save measured evaluation JSON."),
) -> None:
    """Run the 5-experiment quantitative evaluation suite against Sentinel Dojo."""
    with console.status("[cyan]Running Sentinel quantitative benchmark suite...[/cyan]"):
        results = asyncio.run(run_full_evaluation())
        repo = ScanRepository(DatabaseManager())
        repo.save_evaluation(results["eval_id"], results)

    table = Table(title=f"Sentinel Measured Evaluation — {results['eval_id']}")
    table.add_column("Metric", style="bold")
    table.add_column("Target")
    table.add_column("Measured", style="green")
    table.add_column("Status")
    for key, measured in results["metrics"].items():
        target = results["targets"][key]
        ok = measured >= target
        table.add_row(
            key.replace("_", " ").title(),
            f"{target * 100:.0f}%",
            f"{measured * 100:.1f}%",
            "[green]PASS[/green]" if ok else "[red]REVIEW[/red]",
        )
    console.print(table)

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(results, indent=2), encoding="utf-8")
        console.print(f"[cyan]Saved evaluation JSON to {output_json}[/cyan]")


@app.command()
def compare(baseline_id: str, retest_id: str) -> None:
    """Compare two stored scans to verify fixes and detect regressions."""
    repo = ScanRepository(DatabaseManager())
    b_scan = repo.get_scan(baseline_id)
    r_scan = repo.get_scan(retest_id)
    if not b_scan or not r_scan:
        console.print("[red]Scan ID not found in storage.[/red]")
        raise typer.Exit(code=1)
    diff = compare_scans(b_scan, r_scan)
    console.print(
        Panel.fit(
            f"Baseline: [bold]{baseline_id}[/bold] ({diff.baseline_score}) -> "
            f"Retest: [bold]{retest_id}[/bold] ({diff.retest_score}) | "
            f"Delta: [bold green]{diff.score_delta:+.1f}[/bold green]\n"
            f"Resolved: {diff.resolved_count} | Persistent: {diff.persistent_count} | "
            f"New: {diff.new_count} | Regressed: {diff.regressed_count}",
            title="Sentinel Retest Comparison",
        )
    )


@app.command("db-check")
def db_check(url: str = typer.Option("", help="Optional SQLAlchemy DB URL to test (e.g., Altare PostgreSQL).")) -> None:
    """Verify database connectivity (SQLite or Altare.gg PostgreSQL/MySQL)."""
    target_url = url or get_settings().database_url
    res = test_database_connection(target_url)
    if res["ok"]:
        console.print(f"[green]OK[/green] Connected to {res['backend']} ({res['masked_url']})")
    else:
        console.print(f"[red]FAILED[/red] {res['message']}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
