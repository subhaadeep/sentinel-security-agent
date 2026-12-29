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
from sentinel.config import apply_scan_profile_defaults, get_settings, load_scan_profiles
from sentinel.evaluation import run_full_evaluation
from sentinel.models import SCAN_MODULES, VALID_SCAN_MODULE_IDS, ScopeConfig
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

VALID_MODULE_IDS = set(VALID_SCAN_MODULE_IDS)


def _format_checks_summary(checks: list[str]) -> str:
    return ", ".join(checks[:4]) + ("..." if len(checks) > 4 else "")


@app.command("modules")
def list_modules() -> None:
    """List all 8 specialized non-destructive Sentinel scan engines."""
    table = Table(title="Sentinel Specialized Scan Engines (All Non-Destructive)")
    table.add_column("Module ID", style="cyan bold", no_wrap=True)
    table.add_column("Engine Name", style="bold")
    table.add_column("Category")
    table.add_column("Check IDs", style="green")
    table.add_column("Default Profiles", style="dim")
    table.add_column("Safe", no_wrap=True)
    for mod in SCAN_MODULES:
        table.add_row(
            str(mod["id"]),
            str(mod["name"]),
            str(mod["category"]),
            _format_checks_summary(list(mod["checks"])),
            ", ".join(str(p) for p in mod["default_profiles"]),
            "[green]Yes[/green]" if not mod["destructive"] else "[red]No[/red]",
        )
    console.print(table)


@app.command("profiles")
def list_profiles() -> None:
    """List available safe Sentinel scan profiles."""
    profiles = load_scan_profiles()
    table = Table(title="Sentinel Safe Scan Profiles")
    table.add_column("Profile ID", style="cyan bold", no_wrap=True)
    table.add_column("Label", style="bold")
    table.add_column("Limits (pages/depth/reqs)")
    table.add_column("Deep", no_wrap=True)
    table.add_column("Modules", style="green")
    for pid, cfg in profiles.items():
        mods = cfg.get("scan_modules") or []
        mods_str = ", ".join(str(m) for m in mods) if mods else "(default 6)"
        table.add_row(
            pid,
            str(cfg.get("label", pid)),
            f"{cfg.get('max_pages', '-')} / {cfg.get('max_depth', '-')} / {cfg.get('max_requests', '-')}",
            "[green]Yes[/green]" if cfg.get("deep_scan") else "No",
            mods_str,
        )
    console.print(table)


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
    target: str | None = typer.Option(None, "--target", "-t", help="Authorized target URL (http/https). Required unless --scope-file provides target_url."),
    authorized: bool = typer.Option(False, "--authorized", help="Confirm written authorization exists."),
    allow_localhost: bool = typer.Option(False, "--allow-localhost", help="Permit local test targets."),
    profile: str | None = typer.Option(None, "--profile", "-p", help="Safe scan profile name (e.g. passive_standard, deep_scan, api_surface)."),
    deep: bool = typer.Option(False, "--deep", help="Enable Deep Scan mode (runs all 8 specialized non-destructive engines)."),
    modules: str | None = typer.Option(None, "--modules", help="Comma-separated module IDs to run (e.g. api_surface,tls_crypto)."),
    scope_file: Path | None = typer.Option(None, "--scope-file", help="Optional YAML scope config file."),
    output_dir: Path | None = typer.Option(None, "--output-dir", "-o", help="Export JSON + HTML reports here."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Run deterministic rules-only baseline."),
) -> None:
    """Run an authorized non-destructive assessment from the command line."""
    selected_modules: list[str] | None = None
    if modules:
        parsed_mods = [m.strip() for m in modules.split(",") if m.strip()]
        unknown = [m for m in parsed_mods if m not in VALID_MODULE_IDS]
        if unknown:
            console.print(
                f"[bold red]INVALID MODULES:[/bold red] {', '.join(unknown)}. "
                f"Run [cyan]sentinel modules[/cyan] to see valid module IDs."
            )
            raise typer.Exit(code=2)
        selected_modules = list(dict.fromkeys(parsed_mods))

    profiles = load_scan_profiles()
    if profile and profile not in profiles:
        console.print(
            f"[bold red]INVALID PROFILE:[/bold red] '{profile}'. "
            f"Valid profiles: {', '.join(sorted(profiles.keys()))}. Run [cyan]sentinel profiles[/cyan]."
        )
        raise typer.Exit(code=2)

    effective_profile = profile or ("deep_scan" if deep else "passive_standard")
    explicit_fields: set[str] = set()
    if scope_file is not None:
        if not scope_file.exists():
            console.print(f"[bold red]ERROR:[/bold red] Scope file not found: {scope_file}")
            raise typer.Exit(code=2)
        raw = yaml.safe_load(scope_file.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            console.print(f"[bold red]ERROR:[/bold red] Scope file must contain a YAML mapping: {scope_file}")
            raise typer.Exit(code=2)
        if target:
            raw["target_url"] = target
        if allow_localhost:
            raw["allow_localhost"] = True
        if no_ai:
            raw["enable_ai_triage"] = False
        explicit_fields = set(raw.keys())
        scope = ScopeConfig(**raw)
        if authorized:
            scope.written_authorization_confirmed = True
        if profile:
            scope.profile = profile
    else:
        if not target:
            console.print("[bold red]ERROR:[/bold red] Provide --target/-t or --scope-file.")
            raise typer.Exit(code=2)
        host = (urlparse(target).hostname or "").lower()
        scope = ScopeConfig(
            target_url=target,
            allowed_domains=[host] if host else [],
            allow_localhost=allow_localhost,
            profile=effective_profile,
            written_authorization_confirmed=authorized,
            enable_ai_triage=not no_ai,
        )

    if scope.profile in profiles:
        scope = apply_scan_profile_defaults(scope, profiles[scope.profile], explicit_fields=explicit_fields)

    updates: dict[str, object] = {}
    is_deep = bool(deep or scope.profile == "deep_scan" or getattr(scope, "deep_scan", False))
    if "deep_scan" in ScopeConfig.model_fields and is_deep:
        updates["deep_scan"] = True
    if "scan_modules" in ScopeConfig.model_fields:
        if selected_modules is not None:
            updates["scan_modules"] = selected_modules
            if len(selected_modules) == len(SCAN_MODULES):
                updates["deep_scan"] = True
        elif is_deep:
            updates["scan_modules"] = [str(m["id"]) for m in SCAN_MODULES]
    if updates:
        scope = scope.model_copy(update=updates)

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

    deep_intel = getattr(result, "deep_intel", None)
    if deep_intel is not None:
        modules_executed = getattr(deep_intel, "modules_executed", None) or []
        tech_stack = getattr(deep_intel, "tech_stack", None) or []
        waf_cdn = getattr(deep_intel, "waf_cdn", None) or []
        ct_subdomains = getattr(deep_intel, "ct_subdomains", None) or []
        api_docs = getattr(deep_intel, "api_docs_found", None) or []
        graphql_eps = getattr(deep_intel, "graphql_endpoints", None) or []
        source_maps = getattr(deep_intel, "source_maps_found", None) or []
        allowed_methods = getattr(deep_intel, "allowed_methods", None) or []
        js_endpoints = getattr(deep_intel, "js_endpoints", None) or []
        tls_grade = getattr(result.tls_info, "tls_grade", None) if result.tls_info else None
        if any([modules_executed, tech_stack, waf_cdn, ct_subdomains, api_docs, graphql_eps, source_maps]):
            intel_lines: list[str] = []
            if modules_executed:
                intel_lines.append(f"[bold]Modules Executed ({len(modules_executed)}):[/bold] {', '.join(modules_executed)}")
            if tls_grade:
                key_alg = getattr(result.tls_info, "key_algorithm", None) or "unknown"
                key_bits = getattr(result.tls_info, "key_bits", None)
                key_label = f"{key_alg} {key_bits}-bit" if key_bits else key_alg
                intel_lines.append(f"[bold]TLS Crypto Grade:[/bold] {tls_grade} ({key_label})")
            if tech_stack:
                tech_names = [f"{t.name} {t.version}".strip() if getattr(t, "version", None) else t.name for t in tech_stack[:10]]
                intel_lines.append(f"[bold]Tech Stack ({len(tech_stack)}):[/bold] {', '.join(tech_names)}")
            if waf_cdn:
                intel_lines.append(f"[bold]WAF / CDN:[/bold] {', '.join(waf_cdn)}")
            if allowed_methods:
                intel_lines.append(f"[bold]Allowed Methods:[/bold] {', '.join(allowed_methods)}")
            if api_docs or graphql_eps:
                intel_lines.append(
                    f"[bold]API Surface:[/bold] {len(api_docs)} OpenAPI/Swagger, {len(graphql_eps)} GraphQL"
                )
            if source_maps or js_endpoints:
                intel_lines.append(
                    f"[bold]JS Intel:[/bold] {len(js_endpoints)} extracted endpoints, {len(source_maps)} source maps"
                )
            if ct_subdomains:
                intel_lines.append(
                    f"[bold]CT Subdomains ({len(ct_subdomains)}):[/bold] {', '.join(ct_subdomains[:8])}"
                    + (" ..." if len(ct_subdomains) > 8 else "")
                )
            console.print(Panel("\n".join(intel_lines), title="Deep Intelligence Summary", border_style="cyan"))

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
