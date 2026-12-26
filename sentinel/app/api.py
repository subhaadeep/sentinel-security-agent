"""FastAPI backend powering Sentinel Command Center (REST API + SSE live telemetry + Static SPA)."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from fixtures.dojo_app import create_dojo_app
from sentinel import __version__
from sentinel.config import get_settings, load_scan_profiles
from sentinel.evaluation import run_full_evaluation
from sentinel.models import ReviewStatus, ScopeConfig
from sentinel.pipeline import SentinelPipeline
from sentinel.reporting import (
    compare_scans,
    export_html_report,
    export_json_report,
    export_markdown_report,
    export_sarif_report,
)
from sentinel.scanner import detect_zap_availability, parse_zap_baseline_json
from sentinel.storage import DatabaseManager, ScanRepository, test_database_connection
from sentinel.triage import PromptGuard

STATIC_DIR = Path(__file__).resolve().parent / "static"
logger = logging.getLogger("sentinel.api")


def _build_dojo_scope(
    mode: str,
    *,
    operator: str,
    approver: str,
    authorization_reference: str,
) -> ScopeConfig:
    label = "VULNERABLE" if mode == "vulnerable" else "REMEDIATED"
    return ScopeConfig(
        target_url="http://127.0.0.1:8099/",
        allowed_domains=["127.0.0.1"],
        excluded_paths=["/logout", "/delete"],
        allow_subdomains=False,
        allow_localhost=True,
        profile="lab_controlled",
        max_pages=25,
        max_depth=2,
        max_requests=80,
        rate_limit_rps=80.0,
        timeout_seconds=4.0,
        max_response_bytes=524_288,
        follow_redirects=True,
        max_redirects=5,
        check_dns_posture=False,
        check_well_known=True,
        written_authorization_confirmed=True,
        engagement_id=f"SENTINEL-DOJO-{label}",
        operator=operator,
        approver=approver,
        authorization_reference=authorization_reference,
        enable_ai_triage=True,
    )


class ReviewUpdateRequest(BaseModel):
    status: ReviewStatus
    reviewer_notes: str = ""
    reviewed_by: str = "Subhadeep Chowdhury"


class PromptSandboxRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=12000)
    location: str = "html_comment"


class DatabaseCheckRequest(BaseModel):
    database_url: str = Field(..., min_length=5, max_length=1000)


class DojoScanRequest(BaseModel):
    mode: str = Field(default="vulnerable", pattern="^(vulnerable|remediated)$")
    enable_ai_triage: bool = True
    operator: str = "Subhadeep Chowdhury"


def create_app(database_url: str | None = None) -> FastAPI:
    settings = get_settings()
    db = DatabaseManager(database_url=database_url)
    repo = ScanRepository(db)
    prompt_guard = PromptGuard()

    # In-memory registry of active scan SSE event queues
    scan_streams: dict[str, list[asyncio.Queue]] = {}
    scan_history_events: dict[str, list[dict[str, Any]]] = {}
    is_serverless = bool(os.environ.get("VERCEL"))
    auto_seed_state = {"auto_seeded": False, "checked": False}
    seed_lock = asyncio.Lock()

    async def _seed_demo_scans_if_empty() -> None:
        """Auto-seed Baseline + Remediated Dojo demo scans on cold start when DB is empty."""
        async with seed_lock:
            if auto_seed_state["checked"]:
                return
            auto_seed_state["checked"] = True
            try:
                if repo.list_scans(limit=1):
                    return

                vuln_pipe = SentinelPipeline(
                    settings=settings,
                    transport=httpx.ASGITransport(app=create_dojo_app("vulnerable")),
                )
                vuln_scan = await vuln_pipe.run(
                    _build_dojo_scope(
                        "vulnerable",
                        operator="Sentinel Auto-Seed",
                        approver="Built-in Controlled Lab (Sentinel Dojo)",
                        authorization_reference="Auto-seeded demo baseline (vulnerable mode)",
                    ),
                    scan_id="DOJO-BASELINE-VULN",
                )
                repo.save_scan(vuln_scan)

                rem_pipe = SentinelPipeline(
                    settings=settings,
                    transport=httpx.ASGITransport(app=create_dojo_app("remediated")),
                )
                rem_scan = await rem_pipe.run(
                    _build_dojo_scope(
                        "remediated",
                        operator="Sentinel Auto-Seed",
                        approver="Built-in Controlled Lab (Sentinel Dojo)",
                        authorization_reference="Auto-seeded demo retest (remediated mode)",
                    ),
                    scan_id="DOJO-RETEST-FIXED",
                )
                repo.save_scan(rem_scan)

                if repo.get_latest_evaluation() is None:
                    eval_res = await run_full_evaluation()
                    repo.save_evaluation(eval_res["eval_id"], eval_res)

                auto_seed_state["auto_seeded"] = True
                logger.info("Auto-seeded demo scans (DOJO-BASELINE-VULN, DOJO-RETEST-FIXED) and evaluation.")
            except Exception as exc:
                auto_seed_state["checked"] = False
                logger.warning("Auto-seeding demo scans skipped due to startup error: %s", exc)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await _seed_demo_scans_if_empty()
        yield

    app = FastAPI(
        title="Sentinel — AI-Powered Website Security Assessment Agent",
        version=__version__,
        description="Constrained, evidence-driven web security assessment platform with ScopeGuard, Prompt-Injection Shield, and grounded AI triage.",
        lifespan=lifespan,
    )

    cors_origins = settings.parse_cors_origins()
    allow_all_origins = cors_origins == ["*"]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=not allow_all_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    async def _broadcast(scan_id: str, event: dict[str, Any]) -> None:
        scan_history_events.setdefault(scan_id, []).append(event)
        for q in scan_streams.get(scan_id, []):
            await q.put(event)

    async def _run_scan_background(
        scan_id: str,
        scope: ScopeConfig,
        transport: httpx.AsyncBaseTransport | None = None,
        extra_findings: list | None = None,
    ) -> None:
        pipeline = SentinelPipeline(settings=settings, transport=transport)
        try:
            scan = await pipeline.run(
                scope,
                extra_findings=extra_findings,
                on_event=lambda ev: _broadcast(scan_id, ev),
                scan_id=scan_id,
            )
            repo.save_scan(scan)
        except Exception as exc:
            await _broadcast(scan_id, {"type": "scan_error", "scan_id": scan_id, "error": str(exc)})
        finally:
            await _broadcast(scan_id, {"type": "stream_end", "scan_id": scan_id})

    # --- Health & System Meta ---
    @app.get("/api/health")
    async def health():
        provider, model = settings.resolve_active_llm_provider()
        zap_status = detect_zap_availability()
        return {
            "status": "ok",
            "version": __version__,
            "timestamp": datetime.now(UTC).isoformat(),
            "hosted_port": settings.port,
            "serverless": is_serverless,
            "auto_seeded": auto_seed_state["auto_seeded"],
            "database": db.health(),
            "ai": {
                "active_provider": provider,
                "active_model": model,
                "configured_providers": {
                    "gemini": bool(settings.gemini_api_key),
                    "openai": bool(settings.openai_api_key),
                    "anthropic": bool(settings.anthropic_api_key),
                    "ollama": True,
                    "deterministic_baseline": True,
                },
            },
            "zap_adapter": {
                "docker_available": zap_status.docker_available,
                "zap_cli_available": zap_status.zap_cli_available,
                "execution_enabled": zap_status.execution_enabled,
                "mode": zap_status.mode,
            },
        }

    @app.get("/api/profiles")
    async def list_profiles():
        return {"profiles": load_scan_profiles()}

    # --- Scans CRUD & Execution ---
    @app.get("/api/scans")
    async def list_scans(limit: int = Query(default=50, ge=1, le=200)):
        await _seed_demo_scans_if_empty()
        return {"scans": repo.list_scans(limit=limit)}

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str):
        scan = repo.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return scan.model_dump(mode="json")

    @app.delete("/api/scans/{scan_id}")
    async def delete_scan(scan_id: str):
        if not repo.delete_scan(scan_id):
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return {"deleted": True, "scan_id": scan_id}

    @app.post("/api/scans/{scan_id}/rescore")
    async def rescore_scan(scan_id: str):
        """Recompute a stored scan's summary scorecard using the active rubric."""
        scan = repo.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

        from sentinel.checks.normalizer import compute_scan_summary
        from sentinel.triage import TriageEngine

        kwargs: dict[str, Any] = {
            "requests_sent": scan.summary.requests_sent,
            "blocked_out_of_scope": scan.summary.blocked_out_of_scope,
            "prompt_injections": scan.prompt_injections,
            "executive_summary": scan.summary.executive_summary,
        }
        sig_params = inspect.signature(compute_scan_summary).parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
        optional_context = {
            "tls_info": scan.tls_info,
            "dns_posture": scan.dns_posture,
            "redirect_graph": scan.redirect_graph,
        }
        for key, value in optional_context.items():
            if accepts_var_kw or key in sig_params:
                kwargs[key] = value

        scan.summary = compute_scan_summary(scan.findings, scan.assets, **kwargs)
        try:
            triage = TriageEngine(settings=settings)
            scan.summary.executive_summary = triage.synthesize_executive_summary(
                scan.scope.target_url, scan.findings, scan.summary
            )
        except Exception:
            pass

        repo.save_scan(scan)
        return scan.model_dump(mode="json")

    @app.post("/api/scans")
    async def start_scan(scope: ScopeConfig, wait: bool = Query(default=False)):
        if not scope.written_authorization_confirmed:
            raise HTTPException(
                status_code=403,
                detail="Written authorization confirmation is mandatory before launching a scan.",
            )
        # Apply profile defaults if target matches a known profile
        profiles = load_scan_profiles()
        if scope.profile in profiles and not scope.allowed_domains:
            host = (urlparse(scope.target_url).hostname or "").lower()
            if host:
                scope.allowed_domains = [host]

        scan_id = f"SCN-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{abs(hash(scope.target_url + str(datetime.now().timestamp()))) % 100000:05d}"

        if wait or is_serverless:
            if is_serverless:
                scope.max_pages = min(scope.max_pages, 10)
                scope.max_requests = min(scope.max_requests, 25)
                scope.timeout_seconds = min(scope.timeout_seconds, 5.0)
            pipeline = SentinelPipeline(settings=settings)
            try:
                scan = await pipeline.run(scope, scan_id=scan_id)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            repo.save_scan(scan)
            return scan.model_dump(mode="json")

        asyncio.create_task(_run_scan_background(scan_id, scope))
        return {"scan_id": scan_id, "status": "running", "stream_url": f"/api/scans/{scan_id}/stream"}

    @app.post("/api/scans/dojo")
    async def start_dojo_lab_scan(req: DojoScanRequest, wait: bool = Query(default=False)):
        """1-Click Controlled Local Lab (Sentinel Dojo) scan — zero external dependencies."""
        dojo = create_dojo_app(req.mode)
        transport = httpx.ASGITransport(app=dojo)
        label = "Vulnerable" if req.mode == "vulnerable" else "Remediated"
        scope = _build_dojo_scope(
            req.mode,
            operator=req.operator,
            approver="Built-in Controlled Lab (Sentinel Dojo)",
            authorization_reference=f"Local synthetic test target ({label} mode)",
        )
        scope.enable_ai_triage = req.enable_ai_triage
        scan_id = f"DOJO-{req.mode[:4].upper()}-{datetime.now(UTC).strftime('%H%M%S')}"
        if wait or is_serverless:
            pipeline = SentinelPipeline(settings=settings, transport=transport)
            scan = await pipeline.run(scope, scan_id=scan_id)
            repo.save_scan(scan)
            return scan.model_dump(mode="json")

        asyncio.create_task(_run_scan_background(scan_id, scope, transport=transport))
        return {"scan_id": scan_id, "mode": req.mode, "status": "running", "stream_url": f"/api/scans/{scan_id}/stream"}

    @app.get("/api/scans/{scan_id}/stream")
    async def stream_scan_events(scan_id: str):
        """Server-Sent Events stream of constrained pipeline stage transitions."""
        q: asyncio.Queue = asyncio.Queue()
        scan_streams.setdefault(scan_id, []).append(q)

        async def event_gen():
            try:
                # Replay any events emitted before client connected
                past = list(scan_history_events.get(scan_id, []))
                finished = False
                for ev in past:
                    yield f"data: {json.dumps(ev)}\n\n"
                    if ev.get("type") == "stream_end":
                        finished = True
                if finished:
                    return
                while True:
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=25.0)
                        yield f"data: {json.dumps(ev)}\n\n"
                        if ev.get("type") == "stream_end":
                            break
                    except TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                if scan_id in scan_streams and q in scan_streams[scan_id]:
                    scan_streams[scan_id].remove(q)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    # --- Human-in-the-Loop Finding Review ---
    @app.patch("/api/scans/{scan_id}/findings/{finding_id}/review")
    async def review_finding(scan_id: str, finding_id: str, req: ReviewUpdateRequest):
        updated = repo.update_finding_review(
            scan_id,
            finding_id,
            status=req.status,
            reviewer_notes=req.reviewer_notes,
            reviewed_by=req.reviewed_by,
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Scan or finding not found.")
        return updated.model_dump(mode="json")

    # --- Retest Diff Comparison ---
    @app.get("/api/compare")
    async def compare_two_scans(baseline_id: str = Query(...), retest_id: str = Query(...)):
        b_scan = repo.get_scan(baseline_id)
        r_scan = repo.get_scan(retest_id)
        if not b_scan or not r_scan:
            raise HTTPException(status_code=404, detail="One or both scan IDs were not found.")
        diff = compare_scans(b_scan, r_scan)
        return diff.model_dump(mode="json")

    # --- Report Exports ---
    @app.get("/api/scans/{scan_id}/export/{fmt}")
    async def export_report(scan_id: str, fmt: str):
        scan = repo.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found.")
        fmt_l = fmt.lower()
        if fmt_l == "json":
            return Response(
                content=export_json_report(scan),
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}_sentinel_report.json"'},
            )
        if fmt_l == "html":
            return HTMLResponse(
                content=export_html_report(scan),
                headers={"Content-Disposition": f'inline; filename="{scan_id}_sentinel_report.html"'},
            )
        if fmt_l == "sarif":
            return Response(
                content=export_sarif_report(scan),
                media_type="application/sarif+json",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}_sentinel.sarif.json"'},
            )
        if fmt_l in ("md", "markdown"):
            return PlainTextResponse(
                content=export_markdown_report(scan),
                headers={"Content-Disposition": f'attachment; filename="{scan_id}_sentinel_report.md"'},
            )
        raise HTTPException(status_code=400, detail="Unsupported format. Use json, html, sarif, or md.")

    # --- OWASP ZAP Baseline JSON Importer ---
    @app.post("/api/zap/import")
    async def import_zap_report(file: UploadFile = File(...)):
        raw = await file.read()
        if len(raw) > 5_000_000:
            raise HTTPException(status_code=413, detail="ZAP JSON file exceeds 5 MB limit.")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc

        zap_findings = parse_zap_baseline_json(payload)
        if not zap_findings:
            raise HTTPException(status_code=400, detail="No OWASP ZAP alerts found in uploaded report.")

        # Normalize & triage the imported ZAP findings as a dedicated imported assessment
        from sentinel.checks.normalizer import compute_scan_summary, normalize_and_deduplicate
        from sentinel.models import ScanRun
        from sentinel.triage import TriageEngine

        first_asset = zap_findings[0].asset
        parsed_asset = urlparse(first_asset)
        target = f"{parsed_asset.scheme or 'https'}://{parsed_asset.netloc or 'imported.target'}/"
        scope = ScopeConfig(
            target_url=target,
            allowed_domains=[parsed_asset.hostname or "imported.target"],
            allow_localhost=True,
            written_authorization_confirmed=True,
            engagement_id="ZAP-IMPORT",
            operator="ZAP Baseline Import",
            approver="Human Reviewer",
            authorization_reference=f"Imported OWASP ZAP JSON ({file.filename})",
        )
        normalized = normalize_and_deduplicate(zap_findings)
        triage = TriageEngine(settings=settings)
        triaged, audits, prov, mod = await triage.triage_findings(normalized)
        summary = compute_scan_summary(
            triaged, [], requests_sent=0, blocked_out_of_scope=0, prompt_injections=[]
        )
        summary.executive_summary = triage.synthesize_executive_summary(target, triaged, summary)
        scan_id = f"ZAP-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}"
        scan = ScanRun(
            scan_id=scan_id,
            status="completed",
            completed_at=datetime.now(UTC),
            scope=scope,
            ai_provider=prov,
            ai_model=mod,
            findings=triaged,
            audit_logs=audits,
            summary=summary,
        )
        repo.save_scan(scan)
        return scan.model_dump(mode="json")

    # --- Prompt-Injection Firewall Interactive Sandbox ---
    @app.post("/api/security/prompt-sandbox")
    async def prompt_injection_sandbox(req: PromptSandboxRequest):
        res = prompt_guard.inspect_text(req.text, asset="interactive_sandbox", location=req.location)
        return {
            **res,
            "defense_policy": {
                "raw_html_sent_to_llm": False,
                "untrusted_delimiters_applied": True,
                "llm_can_modify_scope": False,
                "llm_can_elevate_severity": False,
                "llm_has_shell_or_network_tools": False,
            },
        }

    # --- Quantitative Evaluation Harness ---
    @app.get("/api/evaluation/latest")
    async def get_latest_evaluation():
        latest = repo.get_latest_evaluation()
        return {"evaluation": latest}

    @app.post("/api/evaluation/run")
    async def trigger_evaluation():
        results = await run_full_evaluation()
        repo.save_evaluation(results["eval_id"], results)
        return results

    # --- Database / Altare.gg Connection Tester ---
    @app.post("/api/settings/test-db")
    async def check_db_url(req: DatabaseCheckRequest):
        return await asyncio.to_thread(test_database_connection, req.database_url)

    # --- Mount built Frontend SPA ---
    if STATIC_DIR.exists() and (STATIC_DIR / "index.html").exists():
        assets_dir = STATIC_DIR / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate = STATIC_DIR / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))

    return app


app = create_app()
