"""
SWA AI Master Multi-Agent Orchestrator
Coordinates multi-phase security assessments, drives background execution,
and synchronizes live state with the database and real-time event bus.
"""

import logging
import asyncio
import datetime
import os
import time
from urllib.parse import urlparse

from agents.attack_surface_agent import AttackSurfaceAgent
from agents.exploit_validator_agent import ExploitValidatorAgent
from agents.fuzzer_agent import FuzzerAgent
from agents.recon_agent import ReconAgent
from agents.remediation_agent import RemediationAgent
from agents.vuln_hunter_agent import VulnHunterAgent
from core.database import db
from core.llm_client import SWALLMClient
from core.models import LogEvent, ScanJob, ScanProfile, ScanStatus
from core.queue_manager import queue_manager
from core.error_sanitizer import safe_error


class SWAOrchestrator:
    @staticmethod
    def _load_ai_key_from_vault() -> str:
        """Reads the legacy ``ai_api_key`` setting, decrypting ``enc:v1`` values."""
        from core import credentials as creds

        raw = db.get_setting("ai_api_key", "") or ""
        if not raw:
            return ""
        if creds.is_encrypted_secret_value(raw):
            try:
                return creds.decrypt_secret_value(raw)
            except Exception:
                # An unreadable envelope is not a usable key. Failing closed
                # here is safer than sending the ciphertext to a provider.
                return ""
        return raw

    def __init__(self, job: ScanJob):
        self.job = job
        self.scan_id = job.id
        self.config = job.config
        
        provider = self.config.ai_provider if self.config.ai_provider != "auto" else db.get_setting("ai_provider", "auto")
        model = self.config.ai_model or db.get_setting("ai_model", "minimax/minimax-m3.1-flash:free")
        # A key that came from the request config is already plaintext; a key
        # read from the settings vault may be an encrypted envelope.  Sending
        # the envelope verbatim as a bearer token makes the provider call fail
        # and leaks the ciphertext to the third party.
        api_key = self.config.ai_api_key or self._load_ai_key_from_vault()
        base_url = self.config.ai_base_url or db.get_setting("ai_base_url")

        self.llm = SWALLMClient(
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url
        )

    async def log(self, message: str, level: str = "INFO", agent: str = "Orchestrator"):
        event = LogEvent(scan_id=self.scan_id, agent=agent, level=level, message=message)
        await queue_manager.emit_log(event)

    async def _run_authoritative_port_discovery(self, recon_data) -> None:
        """Run Nmap against the already-authorized scan target.

        Config (environment, never baked into images):
          SNMK_NMAP_ENABLED=0            disable Nmap and keep socket fallback
          SNMK_NMAP_PORT_SPEC=1-65535    full TCP; 'top1000' or a list also valid
          SNMK_NMAP_PROTOCOL=tcp|udp     separate protocol inventories
          SNMK_NMAP_TIMEOUT=300          bounded timeout in seconds
          SNMK_NMAP_SERVICE_DETECTION=0  skip the dynamic -sV phase
        Failures are logged and leave the socket fallback results intact; a
        failed Nmap run is never reported as a successful/complete scan.
        """
        enabled = os.environ.get("SNMK_NMAP_ENABLED", "1").strip().lower()
        if enabled in ("0", "false", "no", "off"):
            await self.log("Nmap discovery disabled by SNMK_NMAP_ENABLED; using socket fallback.", "WARN")
            return
        try:
            from core.nmap_scan_engine import nmap_scan_engine
            from core.persistent_store import persistent_store
            from core.scope_policy import validate_tool_target

            host = urlparse(self.job.target_url).hostname or self.job.target_url
            scope = validate_tool_target(host, tool_id="nmap")
            if not scope.is_allowed:
                await self.log(f"Nmap skipped - scope refusal: {scope.reason}", "WARN")
                return

            await queue_manager.emit_progress(self.scan_id, 18, "Phase 1/5: Authoritative Nmap Discovery")
            service_detection = os.environ.get(
                "SNMK_NMAP_SERVICE_DETECTION", "1"
            ).strip().lower() not in ("0", "false", "no", "off")
            # Profile-appropriate port scope: a quick sweep must not run a
            # full 1-65535 scan (on Windows, firewall-dropped ports can stall
            # it for minutes). SNMK_NMAP_PORT_SPEC always overrides.
            profile = getattr(getattr(self.job, "config", None), "profile", None)
            profile_value = str(getattr(profile, "value", profile) or "").lower()
            if profile_value in ("quick", "passive_recon", "recon_only"):
                default_port_spec = "top100"
            elif profile_value in ("standard", "owasp_top10", "api_security", "lab_assessment"):
                default_port_spec = "top1000"
            else:
                default_port_spec = "1-65535"
            result = await nmap_scan_engine.run_scan(
                host,
                ports=os.environ.get("SNMK_NMAP_PORT_SPEC", default_port_spec),
                protocol=os.environ.get("SNMK_NMAP_PROTOCOL", "tcp"),
                service_detection=service_detection,
                timeout=float(os.environ.get("SNMK_NMAP_TIMEOUT", "300")),
                scan_id=self.scan_id,
            )
            persistent_store.record_result(self.scan_id, "nmap_ports", {
                "target": host,
                "ports": result.get("ports") or [],
                "hosts": result.get("hosts") or [],
                "scan_info": result.get("scan_info") or {},
                "extraports": result.get("extraports") or [],
                "command": result.get("command", ""),
                "exit_code": result.get("exit_code"),
                "evidence": result.get("evidence") or {},
                "errors": result.get("errors") or [],
                "complete": bool(result.get("complete")),
                "partial": bool(result.get("partial")),
                "timed_out": bool(result.get("timed_out")),
                "cancelled": bool(result.get("cancelled")),
                "duplicate_count": int(result.get("duplicate_count") or 0),
                "duration_seconds": result.get("duration_seconds", 0),
                "raw_summary": result.get("raw_summary", ""),
            })
            if result.get("ports"):
                recon_data.open_ports = result["ports"]
            status = "complete" if result.get("complete") else "partial/failed"
            await self.log(
                f"Nmap discovery {status}: {result.get('raw_summary') or result.get('reason') or 'no results'}",
                "SUCCESS" if result.get("complete") else "WARN",
            )
        except Exception as exc:
            await self.log(
                f"Nmap discovery unavailable; retaining socket fallback results: {safe_error('scan failed', exc)}",
                "WARN",
            )

    async def execute(self):
        start_time = time.time()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        db.update_scan_status(self.scan_id, ScanStatus.RUNNING, started_at=now_iso)
        await queue_manager.broadcast_event("SCAN_STARTED", {"scan_id": self.scan_id, "target": self.job.target_url})

        try:
            # Phase 1: Target Scope Validation & SSRF Enforcement
            await queue_manager.emit_progress(self.scan_id, 5, "Target Scope & Authorization Verification")
            from core.scope_policy import scope_policy
            is_lab = getattr(self.config, "lab_mode", False) or self.job.profile == ScanProfile.LAB_ASSESSMENT
            scope_res = scope_policy.validate_target(
                self.job.target_url,
                explicit_lab_authorization=is_lab
            )
            if not scope_res.is_allowed:
                refusal_msg = f"Scope Policy Refusal: {scope_res.reason}"
                await self.log(refusal_msg, "ERROR")
                db.update_scan_status(self.scan_id, ScanStatus.FAILED)
                db.update_scan_progress(self.scan_id, 100, "Refused - Out of Scope", error=refusal_msg)
                return

            await self.log(f"Scope Verified: {scope_res.reason}", "SUCCESS")

            # Phase 2: Autonomous Reconnaissance
            await queue_manager.emit_progress(self.scan_id, 15, "Phase 1/5: Autonomous Reconnaissance & OSINT")

            # The tool inventory is informational and expensive on a cold
            # cache (a subprocess probe per binary, ~1 min observed): run it
            # concurrently with recon instead of delaying the phase start.
            from core.scanner_integrations import ScannerIntegrations
            inventory_task = asyncio.create_task(asyncio.to_thread(ScannerIntegrations.get_tool_inventory))

            recon_agent = ReconAgent(self.scan_id, self.job.target_url, timeout=self.config.timeout_sec)
            recon_data = await recon_agent.run()

            inventory = await inventory_task
            active_tools = [name for name, meta in inventory.items() if meta["installed"]]
            await self.log(f"Active Scanner Engines: {', '.join(active_tools)}", "INFO")

            # Persist recon immediately: the dashboard reads subdomains from
            # this record, and the Nmap phase below can take minutes. Holding
            # the write until after Nmap made a finished subdomain discovery
            # look like "No Subdomains Discovered" for the whole scan.
            db.update_scan_recon(self.scan_id, recon_data, 0)
            self.job.recon_data = recon_data

            # Phase 2b: Authoritative Nmap discovery.  The built-in socket
            # prober is a fallback, not the source of truth for port state.
            # Full TCP (-p-) is the default; every observed state is preserved.
            await self._run_authoritative_port_discovery(recon_data)
            db.update_scan_recon(self.scan_id, recon_data, 0)

            # Harvest any Subdomain Takeover findings discovered by Amass engine
            takeover_findings = getattr(recon_agent, "takeover_findings", [])
            for tf in takeover_findings:
                db.save_finding(tf)
                await queue_manager.emit_finding(tf)

            # Harvest any Recon findings (missing headers, sensitive asset disclosures)
            recon_findings = getattr(recon_agent, "recon_findings", [])
            for rf in recon_findings:
                db.save_finding(rf)
                await queue_manager.emit_finding(rf)

            if self.job.profile in [ScanProfile.RECON_ONLY, ScanProfile.PASSIVE_RECON]:
                await self._finalize_scan(start_time, recon_data)
                return

            # Phase 3: Attack Surface & API Discovery
            await queue_manager.emit_progress(self.scan_id, 35, "Phase 2/6: Attack Surface & API Route Discovery")
            effective_base_url = recon_agent.base_url

            # If recon detected open ports, ensure web ports are checked
            open_port_nums = [p["port"] for p in getattr(recon_data, "open_ports", []) if isinstance(p, dict)]
            domain = recon_agent.domain

            # Auto-detect responsive web port if original target was https and port 443 closed
            if effective_base_url.startswith("https://") and 443 not in open_port_nums and 80 in open_port_nums:
                effective_base_url = f"http://{domain}:80"

            surface_agent = AttackSurfaceAgent(
                self.scan_id,
                effective_base_url,
                max_depth=self.config.max_depth,
                concurrency=self.config.concurrency
            )
            endpoints = await surface_agent.run()

            # Phase 4: High-Accuracy Path & Parameter Fuzzing
            if self.config.enable_fuzzing:
                await queue_manager.emit_progress(self.scan_id, 55, "Phase 3/6: Anomaly-Filtered Path & Parameter Fuzzing")
                fuzzer = FuzzerAgent(
                    self.scan_id,
                    effective_base_url,
                    concurrency=self.config.concurrency,
                    timeout=self.config.timeout_sec
                )
                fuzz_results = await fuzzer.run()
                recon_data.fuzzing_results = fuzz_results.get("paths", [])
                recon_data.fuzzed_parameters = fuzz_results.get("parameters", [])

                # Integrate discovered fuzzed routes into endpoint testing
                from core.models import DiscoveredEndpoint
                for p in fuzz_results.get("paths", []):
                    endpoints.append(DiscoveredEndpoint(
                        url=p["url"],
                        method="GET",
                        status_code=p.get("status"),
                        content_type=p.get("content_type"),
                        title=p.get("title"),
                        is_api="api" in p.get("path", "").lower()
                    ))

            # Incorporate live discovered subdomains into the assessment scope
            if recon_data and recon_data.subdomains:
                from core.models import DiscoveredEndpoint
                proto = "https" if recon_agent.base_url.startswith("https") else "http"
                for sub in recon_data.subdomains[:6]:
                    sub_name = sub.get("subdomain")
                    sub_status = sub.get("status") or sub.get("status_code")
                    if sub_name and sub_status in [200, 301, 302, 307, 308, 401, 403]:
                        sub_url = f"{proto}://{sub_name}"
                        if not any(ep.url.startswith(sub_url) for ep in endpoints):
                            endpoints.append(DiscoveredEndpoint(
                                url=sub_url,
                                method="GET",
                                status_code=sub_status,
                                content_type="text/html",
                                title=f"Discovered Subdomain: {sub_name}",
                                is_api="api" in sub_name.lower() or "billing" in sub_name.lower() or "admin" in sub_name.lower()
                            ))

            db.update_scan_recon(self.scan_id, recon_data, len(endpoints))

            # Ensure at least root endpoint is in target list
            if not endpoints:
                from core.models import DiscoveredEndpoint
                endpoints.append(DiscoveredEndpoint(
                    url=effective_base_url,
                    method="GET",
                    status_code=200,
                    content_type="text/html",
                    title="Root Target"
                ))

            # Also seed any other open web ports as candidate endpoints for thorough auditing
            for wp in open_port_nums:
                if wp in (80, 8080, 8000, 8001, 3000, 5000, 8888, 8443) and wp != 443:
                    proto = "https" if wp == 8443 else "http"
                    wp_url = f"{proto}://{domain}:{wp}"
                    if not any(ep.url.startswith(wp_url) or ep.url == f"{proto}://{domain}" for ep in endpoints):
                        endpoints.append(DiscoveredEndpoint(
                            url=wp_url,
                            method="GET",
                            status_code=200,
                            content_type="text/html",
                            title=f"Open Web Service (Port {wp})"
                        ))

            # Phase 5: Vulnerability Hunting with Modular OWASP Plugins & Scanner Integrations
            await queue_manager.emit_progress(self.scan_id, 70, "Phase 4/6: Autonomous OWASP Top 10 Hunting")
            vuln_agent = VulnHunterAgent(self.scan_id, endpoints, concurrency=self.config.concurrency)
            candidate_findings = await vuln_agent.run(recon_data=recon_data)
            if takeover_findings:
                candidate_findings.extend(takeover_findings)
            if recon_findings:
                candidate_findings.extend(recon_findings)

            # Check for Nuclei Safe Scan if binary is present
            from core.scanner_integrations import ScannerIntegrations
            inventory = ScannerIntegrations.get_tool_inventory()
            if inventory.get("nuclei", {}).get("installed"):
                await self.log("Invoking Nuclei safe detection templates...", "INFO")
                nuclei_findings, _ = await ScannerIntegrations.run_nuclei_safe(effective_base_url, self.scan_id)
                candidate_findings.extend(nuclei_findings)
                await self.log(f"Nuclei completed with {len(nuclei_findings)} findings.", "SUCCESS")

            # Check for Optional SQLmap Lab Detection (Disabled by default, non-destructive only)
            if getattr(self.config, "enable_sqlmap_lab", False) and getattr(self.config, "lab_mode", False):
                await self.log("Authorized Lab Mode: Running non-destructive SQLmap detection...", "INFO")
                target_test_url = endpoints[0].url if endpoints else recon_agent.base_url
                sqlmap_findings, _ = await ScannerIntegrations.run_sqlmap_safe_detection(
                    target_test_url,
                    self.scan_id,
                    is_lab_mode_authorized=True
                )
                candidate_findings.extend(sqlmap_findings)

            # Phase 5.5: Unified Multi-Tier Workforce Execution (registry-driven count)
            if self.job.profile in [ScanProfile.ALL_TOOLS, ScanProfile.FULL_RED_TEAM] or getattr(self.job, "profile", "") == "all_tools":
                await queue_manager.emit_progress(self.scan_id, 78, "Executing All Registered Autonomous Cybersecurity Agents Across 6 Tiers")
                from core.agent_registry import agent_registry
                workforce_res = await agent_registry.execute_all_agents(
                    scan_id=self.scan_id,
                    target=self.job.target_url,
                    recon_data=recon_data.__dict__ if hasattr(recon_data, "__dict__") else recon_data,
                    endpoints=endpoints,
                    log_fn=self.log
                )
                await self.log(f"All registered agents completed operations: {workforce_res['successful_agents']} successful.", "SUCCESS")

            # Phase 6: Exploit Validation & PoC Generation
            await queue_manager.emit_progress(self.scan_id, 85, "Phase 5/6: Active Exploit & PoC Validation")
            validator_agent = ExploitValidatorAgent(self.scan_id, self.llm)
            validated_findings = await validator_agent.run(candidate_findings)

            # Phase 7: Tailored Remediation Patches
            await queue_manager.emit_progress(self.scan_id, 95, "Phase 6/6: Synthesizing Code Patches & Reports")
            remediation_agent = RemediationAgent(self.scan_id, self.llm, recon_data)
            final_findings = await remediation_agent.run(validated_findings)

            # Persist the enrichment.
            #
            # The exploit validator and the remediation agent enrich the
            # findings in memory (verified CVSS, PoC command, explanation,
            # remediation patch).  Those changes used to be discarded: the
            # orchestrator never wrote them back, so the database - and
            # therefore every report, export and API response - kept the
            # pre-validation values.
            persisted = 0
            for finding in final_findings:
                try:
                    persisted += db.update_finding_enrichment(finding)
                except Exception as enrich_err:
                    await self.log(
                        f"Could not persist enrichment for {finding.id}: {enrich_err}",
                        "WARN",
                    )
            await self.log(
                "Persisted exploit-validation and remediation enrichment "
                f"for {persisted} finding(s).",
                "SUCCESS",
            )

            # Finalize
            await self._finalize_scan(start_time, recon_data)

        except asyncio.CancelledError:
            await self.log("Scan was cancelled by user.", "WARN")
            db.update_scan_status(self.scan_id, ScanStatus.CANCELLED)
            # Force the counter refresh: the per-finding refresh is
            # coalesced, so without this a cancelled scan would publish
            # stale finding counts.
            try:
                db.update_scan_counts(self.scan_id, force=True)
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
        except Exception as e:
            await self.log(f"Scan encountered an unexpected error: {e!s}", "ERROR")
            db.update_scan_status(self.scan_id, ScanStatus.FAILED)
            # Force the counter refresh (see the cancellation path).
            try:
                db.update_scan_counts(self.scan_id, force=True)
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
            db.update_scan_progress(self.scan_id, 100, "Failed", error=safe_error("Scan failed.", e))
        finally:
            if self.scan_id in queue_manager.active_tasks:
                del queue_manager.active_tasks[self.scan_id]

    async def _finalize_scan(self, start_time: float, recon_data):
        duration = round(time.time() - start_time, 2)
        completed_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        db.update_scan_status(self.scan_id, ScanStatus.COMPLETED, completed_at=completed_iso, duration_seconds=duration)
        db.update_scan_progress(self.scan_id, 100, "Completed")
        db.update_scan_counts(self.scan_id)
        
        updated_scan = db.get_scan(self.scan_id)
        findings_count = updated_scan.findings_count if updated_scan else 0
        findings = db.get_findings_by_scan(self.scan_id)

        # 1. Ingest into Relationship-Based Security Knowledge Graph
        try:
            from core.knowledge_graph import knowledge_graph_engine
            if updated_scan:
                knowledge_graph_engine.ingest_scan(updated_scan, findings, recon_data)
                await self.log("Synchronized assessment into Security Knowledge Graph.", "INFO")
        except Exception as ge:
            await self.log(f"Knowledge Graph sync warning: {ge!s}", "WARN")

        # 2. Continuous Attack Surface Intelligence & EASM Drift
        try:
            from core.attack_surface_intel import attack_surface_intel
            if updated_scan and recon_data:
                drift_events = attack_surface_intel.evaluate_drift(updated_scan, recon_data)
                await self.log(f"EASM drift evaluation: {len(drift_events)} change events recorded.", "INFO")
        except Exception as de:
            await self.log(f"EASM drift warning: {de!s}", "WARN")

        # 3. Synchronize Findings to Remediation Lifecycle Board
        try:
            from core.remediation_engine import remediation_engine
            for f in findings:
                remediation_engine.create_ticket_from_finding(f, self.job.target_url)
            await self.log(f"Remediation Board initialized with {len(findings)} lifecycle tickets.", "INFO")
        except Exception as re:
            await self.log(f"Remediation ticket warning: {re!s}", "WARN")

        # 4. Generate Enterprise Reports Archive
        try:
            from reports.enterprise_reports import (
                ReportTemplateType,
                enterprise_report_engine,
            )
            enterprise_report_engine.generate_report(ReportTemplateType.EXECUTIVE_ASSESSMENT, target=self.job.target_url, scan_id=self.scan_id)
            enterprise_report_engine.generate_report(ReportTemplateType.FULL_TECHNICAL_ASSESSMENT, target=self.job.target_url, scan_id=self.scan_id)
            await self.log("Enterprise Executive and Technical audit reports generated.", "SUCCESS")
        except Exception as rpe:
            await self.log(f"Report generation warning: {rpe!s}", "WARN")

        # 5. Update Global Application Security Context
        try:
            db.save_global_context({
                "target": self.job.target_url,
                "active_scan_id": self.scan_id,
                "active_scan_status": "COMPLETED",
                "target_authorized": True
            })
        except Exception:
            logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        await self.log(
            f"Assessment completed in {duration}s. {findings_count} findings recorded "
            "(verification status is stored per finding).",
            "SUCCESS",
        )
        await queue_manager.broadcast_event("SCAN_COMPLETED", {
            "scan_id": self.scan_id,
            "duration_seconds": duration,
            "findings_count": findings_count
        })
