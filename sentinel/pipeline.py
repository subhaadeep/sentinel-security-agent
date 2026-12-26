"""Constrained, observable Sentinel state machine orchestrating all assessment stages.

Stages:
1. INITIALIZE        — Validate scope config and create scan record
2. SCOPE_GUARD       — Arm allowlist, SSRF guard, redirect rules, and require written authorization
3. DISCOVER          — Bounded crawl, TLS handshake inspection, well-known discovery
4. INSPECT           — Deterministic HTTP/TLS/header/CSP/cookie/redirect/CORS/DOM/DNS checks
5. PROMPT_SANITIZE   — Detect & neutralize adversarial prompt-injection payloads in responses
6. NORMALIZE         — Common finding schema, deterministic fingerprinting, deduplication
7. AI_TRIAGE         — Bounded structured LLM (or deterministic offline) triage
8. VALIDATE          — Schema check, citation grounding verification, anti-severity-elevation gate
9. REPORT            — Posture scoring, executive summary synthesis, data minimization, persistence
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from sentinel import __version__
from sentinel.checks import (
    compute_scan_summary,
    normalize_and_deduplicate,
    run_api_surface_checks,
    run_content_dom_checks,
    run_cookie_checks,
    run_dns_posture_checks,
    run_exposure_hygiene_checks,
    run_header_checks,
    run_redirect_and_cors_checks,
    run_tech_js_intel_checks,
    run_tls_https_checks,
)
from sentinel.config import Settings, get_settings
from sentinel.discovery import BoundedCrawler, ScopeGuard
from sentinel.models import (
    AuditEvent,
    Finding,
    PipelineStage,
    ScanRun,
    ScopeConfig,
    StageMetric,
)
from sentinel.triage import PromptGuard, TriageEngine

EventCallback = Callable[[dict[str, Any]], Awaitable[None]]


class SentinelPipeline:
    """Executes an end-to-end authorized website security assessment."""

    def __init__(
        self,
        settings: Settings | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.transport = transport
        self.prompt_guard = PromptGuard()
        self.triage_engine = TriageEngine(settings=self.settings, prompt_guard=self.prompt_guard)

    async def _emit(self, cb: EventCallback | None, payload: dict[str, Any]) -> None:
        if cb is not None:
            await cb(payload)

    async def run(
        self,
        scope: ScopeConfig,
        *,
        extra_findings: list[Finding] | None = None,
        on_event: EventCallback | None = None,
        scan_id: str | None = None,
    ) -> ScanRun:
        """Run the full constrained Sentinel assessment workflow."""
        sid = scan_id or f"SCN-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
        scan = ScanRun(
            scan_id=sid,
            status="running",
            scope=scope,
            tool_version=__version__,
        )

        async def record_stage(stage: PipelineStage, t0: float, summary: str, status: str = "completed") -> None:
            dur = round((time.perf_counter() - t0) * 1000.0, 2)
            metric = StageMetric(stage=stage, status=status, duration_ms=dur, summary=summary)
            scan.stage_metrics.append(metric)
            await self._emit(
                on_event,
                {
                    "type": "stage_update",
                    "scan_id": sid,
                    "stage": stage.value,
                    "status": status,
                    "duration_ms": dur,
                    "summary": summary,
                },
            )

        try:
            # Stage 1: INITIALIZE
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.INITIALIZE.value})
            scan.audit_logs.append(
                AuditEvent(
                    stage="initialize",
                    event_type="scan_started",
                    message=f"Initialized Sentinel assessment {sid} for {scope.target_url}",
                    details={
                        "profile": scope.profile,
                        "engagement_id": scope.engagement_id,
                        "operator": scope.operator,
                    },
                )
            )
            await record_stage(PipelineStage.INITIALIZE, t0, f"Loaded profile '{scope.profile}' for {scope.target_url}")

            # Stage 2: SCOPE_GUARD
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.SCOPE_GUARD.value})
            guard = ScopeGuard(scope)
            guard.require_authorization()
            seed_dec = guard.check_url(scope.target_url, context="seed_validation")
            if not seed_dec.allowed:
                raise PermissionError(f"Target rejected by ScopeGuard: {seed_dec.reason}")
            await record_stage(
                PipelineStage.SCOPE_GUARD,
                t0,
                f"Authorization verified; allowlist={sorted(guard.allowed_domains)}, budget={scope.max_requests} reqs",
            )

            # Stage 3: DISCOVER
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.DISCOVER.value})
            crawler = BoundedCrawler(guard, transport=self.transport)
            discovery = await crawler.run()
            scan.tls_info = discovery.tls_info
            scan.assets = discovery.assets
            scan.redirect_graph = discovery.redirect_graph
            scan.blocked_urls = list(guard.blocked_records)
            scan.audit_logs.extend(guard.audit_events)
            scan.audit_logs.extend(discovery.audit_events)
            await record_stage(
                PipelineStage.DISCOVER,
                t0,
                f"Discovered {len(discovery.assets)} assets ({guard.requests_made} reqs, {len(guard.blocked_records)} blocked)",
            )

            # Stage 4: INSPECT (Modular Deterministic Security Engines)
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.INSPECT.value})
            active_modules = scope.effective_scan_modules()
            active_module_set = set(active_modules)
            is_deep = scope.profile == "deep_scan" or scope.deep_scan
            modules_executed: list[str] = []
            raw_findings: list[Finding] = []
            discovered_source_maps: list[str] = []

            if "tls_crypto" in active_module_set:
                raw_findings.extend(run_tls_https_checks(seed_dec.normalized_url, discovery.tls_info))
                modules_executed.append("tls_crypto")

            if "headers_csp" in active_module_set:
                raw_findings.extend(run_header_checks(discovery.assets))
                modules_executed.append("headers_csp")

            if "cookies_cors" in active_module_set:
                raw_findings.extend(run_cookie_checks(discovery.assets))
                raw_findings.extend(run_redirect_and_cors_checks(discovery.assets, discovery.redirect_graph))
                modules_executed.append("cookies_cors")

            if "content_secrets" in active_module_set:
                raw_findings.extend(
                    run_content_dom_checks(
                        discovery.assets,
                        robots_txt=discovery.robots_txt,
                        security_txt=discovery.security_txt,
                        origin_url=seed_dec.normalized_url,
                    )
                )
                modules_executed.append("content_secrets")

            if "tech_supply_chain" in active_module_set:
                tech_findings, tech_intel = await run_tech_js_intel_checks(
                    seed_dec.normalized_url,
                    discovery.assets,
                    guard,
                    fetch_bundles=is_deep,
                    transport=self.transport,
                )
                raw_findings.extend(tech_findings)
                scan.deep_intel.tech_stack = tech_intel["tech_stack"]
                scan.deep_intel.waf_cdn = tech_intel["waf_cdn"]
                scan.deep_intel.js_endpoints = tech_intel["js_endpoints"]
                scan.deep_intel.js_bundles_inspected = tech_intel["js_bundles_inspected"]
                discovered_source_maps = tech_intel["source_maps_discovered"]
                modules_executed.append("tech_supply_chain")

            if "sensitive_exposure" in active_module_set:
                exp_findings, exp_intel = await run_exposure_hygiene_checks(
                    seed_dec.normalized_url,
                    guard,
                    assets=discovery.assets,
                    discovered_source_maps=discovered_source_maps,
                    transport=self.transport,
                )
                raw_findings.extend(exp_findings)
                scan.deep_intel.source_maps_found = exp_intel["source_maps_found"]
                modules_executed.append("sensitive_exposure")

            if "api_surface" in active_module_set:
                api_findings, api_intel = await run_api_surface_checks(
                    seed_dec.normalized_url,
                    discovery.assets,
                    guard,
                    transport=self.transport,
                )
                raw_findings.extend(api_findings)
                scan.deep_intel.allowed_methods = api_intel["allowed_methods"]
                scan.deep_intel.api_docs_found = api_intel["api_docs_found"]
                scan.deep_intel.graphql_endpoints = api_intel["graphql_endpoints"]
                modules_executed.append("api_surface")

            if "dns_email_infra" in active_module_set and scope.check_dns_posture and self.transport is None:
                dns_posture, dns_findings = await asyncio.to_thread(
                    run_dns_posture_checks,
                    seed_dec.normalized_url,
                    enabled=True,
                    deep_scan=is_deep,
                )
                scan.dns_posture = dns_posture
                scan.deep_intel.ct_subdomains = list(dns_posture.get("ct_subdomains", []))
                raw_findings.extend(dns_findings)
                modules_executed.append("dns_email_infra")

            scan.deep_intel.modules_executed = modules_executed
            scan.blocked_urls = list(guard.blocked_records)

            if extra_findings:
                raw_findings.extend(extra_findings)
            await record_stage(
                PipelineStage.INSPECT,
                t0,
                (
                    f"Executed {len(modules_executed)} engine(s) [{', '.join(modules_executed)}] "
                    f"({len(raw_findings)} raw observations)"
                ),
            )

            # Stage 5: PROMPT_SANITIZE (Adversarial Prompt-Injection Shield)
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.PROMPT_SANITIZE.value})
            pi_events, pi_findings = self.prompt_guard.scan_assets(discovery.assets)
            scan.prompt_injections = pi_events
            raw_findings.extend(pi_findings)
            if pi_events:
                scan.audit_logs.append(
                    AuditEvent(
                        stage="prompt_sanitize",
                        event_type="prompt_injection_neutralized",
                        message=f"Detected and neutralized {len(pi_events)} adversarial prompt-injection payload(s).",
                        details={"count": len(pi_events), "patterns": sorted({e.pattern_matched for e in pi_events})},
                    )
                )
            await record_stage(
                PipelineStage.PROMPT_SANITIZE,
                t0,
                f"Scanned untrusted content; {len(pi_events)} prompt-injection payload(s) neutralized",
            )

            # Stage 6: NORMALIZE
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.NORMALIZE.value})
            exposure = "internal_lab" if scope.allow_localhost else "public"
            normalized = normalize_and_deduplicate(raw_findings, exposure=exposure)
            scan.findings = normalized
            await record_stage(
                PipelineStage.NORMALIZE,
                t0,
                f"Deduplicated {len(raw_findings)} raw observations -> {len(normalized)} canonical findings",
            )

            # Stage 7 & 8: AI_TRIAGE & VALIDATE
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.AI_TRIAGE.value})
            if scope.enable_ai_triage and scan.findings:
                triaged, triage_audits, provider, model = await self.triage_engine.triage_findings(
                    scan.findings,
                    provider_override=scope.llm_provider_override,
                )
                scan.findings = triaged
                scan.ai_provider = provider
                scan.ai_model = model
                scan.audit_logs.extend(triage_audits)
                await record_stage(
                    PipelineStage.AI_TRIAGE,
                    t0,
                    f"Triaged {len(scan.findings)} findings via {provider} ({model})",
                )

                t_val = time.perf_counter()
                await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.VALIDATE.value})
                verified = sum(1 for f in scan.findings if f.ai_triage and f.ai_triage.grounding_verified)
                await record_stage(
                    PipelineStage.VALIDATE,
                    t_val,
                    f"Evidence-grounding & severity-ceiling verification passed for {verified}/{len(scan.findings)} findings",
                )
            else:
                scan.ai_provider = "rules_only"
                scan.ai_model = "deterministic"
                await record_stage(PipelineStage.AI_TRIAGE, t0, "AI triage disabled; rule-only baseline mode", status="skipped")
                await record_stage(PipelineStage.VALIDATE, time.perf_counter(), "Deterministic schema verified")

            # Stage 9: REPORT (Scoring, Executive Summary, Data Minimization)
            t0 = time.perf_counter()
            await self._emit(on_event, {"type": "stage_start", "scan_id": sid, "stage": PipelineStage.REPORT.value})
            # Data minimization: strip raw HTML body excerpts before storing scan
            for asset in scan.assets:
                asset.body_excerpt = ""

            prelim_summary = compute_scan_summary(
                scan.findings,
                scan.assets,
                requests_sent=guard.requests_made,
                blocked_out_of_scope=len(guard.blocked_records),
                prompt_injections=scan.prompt_injections,
                tls_info=scan.tls_info,
                dns_posture=scan.dns_posture,
                redirect_graph=scan.redirect_graph,
                deep_intel=scan.deep_intel,
            )
            prelim_summary.executive_summary = self.triage_engine.synthesize_executive_summary(
                scope.target_url, scan.findings, prelim_summary
            )
            scan.summary = prelim_summary
            scan.status = "completed"
            scan.completed_at = datetime.now(UTC)
            await record_stage(
                PipelineStage.REPORT,
                t0,
                f"Assessment finalized: Score {scan.summary.security_score}/100 (Grade {scan.summary.grade})",
            )

            await self._emit(
                on_event,
                {
                    "type": "scan_completed",
                    "scan_id": sid,
                    "score": scan.summary.security_score,
                    "grade": scan.summary.grade,
                    "total_findings": scan.summary.total_findings,
                },
            )
            return scan

        except PermissionError as exc:
            scan.status = "blocked"
            scan.error_message = str(exc)
            scan.completed_at = datetime.now(UTC)
            scan.audit_logs.append(
                AuditEvent(stage="scope_guard", event_type="scan_blocked", message=str(exc))
            )
            await self._emit(on_event, {"type": "scan_error", "scan_id": sid, "error": str(exc)})
            raise
        except Exception as exc:
            scan.status = "failed"
            scan.error_message = str(exc)
            scan.completed_at = datetime.now(UTC)
            scan.audit_logs.append(
                AuditEvent(stage="pipeline", event_type="scan_failed", message=str(exc))
            )
            await self._emit(on_event, {"type": "scan_error", "scan_id": sid, "error": str(exc)})
            raise
