"""
SNMK MAP - AI Network Investigation Assistant

Answers user queries grounded in real collected MAP evidence using SNMK's
existing LLM provider integrations (OpenAI, Anthropic, Gemini, OpenRouter,
Ollama) when one is configured, and a deterministic expert engine otherwise.

The deterministic engine only states what it actually derived from the live
telemetry: it never claims payload inspection, checksum validation or threat
reputation work that did not run. Provider answers and local answers are
labelled distinctly in the response metadata.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from core.llm_client import SWALLMClient
from core.network.interfaces import get_local_network_info
from core.network.packet_engine import live_capture
from core.error_sanitizer import safe_log_text

logger = logging.getLogger("snmk.map.ai_assistant")

# Ports commonly abused by malware or exposed by mistake. A flow to one of
# these is reported as an observation, not as proof of compromise.
SENSITIVE_PORTS = {
    21: "FTP (cleartext)",
    23: "Telnet (cleartext)",
    2323: "Telnet alternative",
    4444: "Metasploit default handler",
    5555: "Android ADB",
    6667: "IRC",
    1337: "Common backdoor port",
    31337: "Back Orifice",
}

# Work this engine does NOT perform. Stated explicitly so an empty result is
# never mistaken for a clean bill of health.
NOT_PERFORMED = (
    "payload inspection, checksum validation, DNS entropy scoring, "
    "credential extraction and threat-reputation lookups"
)


class MapAiAssistant:
    """AI Investigation Assistant grounded in real network telemetry."""

    def __init__(self):
        self.llm_client = SWALLMClient()

    async def answer_query(self, query: str, context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Processes network questions against active MAP telemetry context."""
        query_str = query.strip()
        local_info = get_local_network_info()
        capture_status = live_capture.get_status()
        flows = live_capture.get_flows()
        flow_analysis = self._analyze_flows(flows)

        # Build grounded telemetry context
        telemetry_summary = {
            "local_host": {
                "hostname": local_info.hostname,
                "local_ip": local_info.local_ipv4,
                "gateway_ip": local_info.gateway_ip,
                "primary_interface": local_info.primary_interface,
                "driver": local_info.capture_driver_type
            },
            "capture_session": {
                "total_packets": capture_status.get("packet_count", 0),
                "total_flows": len(flows),
                "active_interface": capture_status.get("interface", "default"),
                "protocol_mix": flow_analysis["protocol_mix"],
                "bytes_observed": flow_analysis["total_bytes"],
                "sensitive_port_flows": flow_analysis["sensitive"],
            },
            "recent_flows": [
                {
                    "flow": f"{f.source_ip}:{f.source_port} -> {f.destination_ip}:{f.destination_port}",
                    "protocol": f.protocol,
                    "packets": f.packets_sent + f.packets_received,
                    "bytes": f.bytes_sent + f.bytes_received
                }
                for f in flows[:10]
            ],
            "client_context": context or {}
        }

        llm_status = self.llm_client.get_status()
        # get_status() reports mode/has_api_key; there is no "configured" key.
        llm_available = llm_status.get("mode") == "llm_assisted" and llm_status.get("has_api_key") is True

        system_prompt = (
            "You are the MAP Network Intelligence & Forensics AI Specialist inside SNMK.\n"
            "Analyze user queries regarding network origins, packet captures, protocols, IP routing, "
            "and geolocation strictly based on verifiable evidence. Distinguish direct observations from inferences. "
            "Never assert physical identity behind an IP address. Explain limitations clearly."
        )

        user_prompt = (
            f"User Query: {query_str}\n\n"
            f"Grounded MAP Telemetry Context:\n{json.dumps(telemetry_summary, indent=2)}\n\n"
            "Provide a concise, professional intelligence assessment with: "
            "1. Primary Findings, 2. Supporting Evidence, 3. Protocol / Infrastructure Analysis, 4. Limitations & Caveats."
        )

        response_text = ""
        fallback_reason: str | None = None
        if llm_available:
            try:
                response_text = await self.llm_client._call_llm(
                    prompt=user_prompt,
                    system_instruction=system_prompt
                ) or ""
                if not response_text:
                    fallback_reason = "empty provider response"
            except Exception as e:
                logger.warning(f"LLM call failed: {safe_log_text(e)}. Falling back to expert heuristics.")
                fallback_reason = "provider call failed"
                response_text = ""
        else:
            fallback_reason = "no provider configured"

        used_provider = bool(response_text)
        if not used_provider:
            response_text = self._expert_heuristic_answer(query_str, telemetry_summary, flow_analysis)

        evidence_citations = [
            f"Local telemetry from vantage point {local_info.hostname} ({local_info.local_ipv4})",
            f"Observed {capture_status.get('packet_count', 0)} frames across {len(flows)} flows",
        ]
        if flow_analysis["protocol_mix"]:
            evidence_citations.append(
                "Protocol mix: " + ", ".join(f"{k}={v}" for k, v in flow_analysis["protocol_mix"].items())
            )

        return {
            "query": query_str,
            "response": response_text,
            # Only name the provider/model when its output is what is returned.
            "provider_used": llm_status.get("provider") if used_provider else "Local expert engine",
            "model_used": llm_status.get("model") if used_provider else "Deterministic rules",
            "ai_status": "provider_answer" if used_provider else (
                "fallback_after_error" if llm_available else "not_configured"
            ),
            "fallback_reason": None if used_provider else fallback_reason,
            "evidence_citations": evidence_citations,
        }

    @staticmethod
    def _analyze_flows(flows: list[Any]) -> dict[str, Any]:
        """Deterministic, evidence-only summary of the captured flows."""
        protocol_mix: dict[str, int] = {}
        top_destinations: dict[str, int] = {}
        sensitive: list[str] = []
        total_bytes = 0
        total_packets = 0
        for f in flows:
            proto = str(f.protocol or "UNKNOWN").upper()
            protocol_mix[proto] = protocol_mix.get(proto, 0) + 1
            packets = f.packets_sent + f.packets_received
            nbytes = f.bytes_sent + f.bytes_received
            total_packets += packets
            total_bytes += nbytes
            dest = f"{f.destination_ip}:{f.destination_port}"
            top_destinations[dest] = top_destinations.get(dest, 0) + nbytes
            if f.destination_port in SENSITIVE_PORTS:
                sensitive.append(f"{f.source_ip} -> {dest} ({SENSITIVE_PORTS[f.destination_port]})")
        top = sorted(top_destinations.items(), key=lambda kv: kv[1], reverse=True)[:5]
        return {
            "protocol_mix": protocol_mix,
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "top_destinations": top,
            "sensitive": sensitive[:10],
        }

    def _expert_heuristic_answer(self, query: str, context: dict[str, Any], analysis: dict[str, Any]) -> str:
        """Deterministic expert answers when no external LLM API key is configured.

        Every statement is derived from the telemetry passed in. What was not
        checked is stated explicitly instead of being implied to be clean.
        """
        q = query.lower()
        local = context["local_host"]
        cap = context["capture_session"]
        mix = ", ".join(f"{k}={v}" for k, v in analysis["protocol_mix"].items()) or "none observed"
        top = ", ".join(f"{d} ({b} B)" for d, b in analysis["top_destinations"]) or "none observed"

        if "origin" in q or "where is" in q or "ip" in q:
            return (
                "### Network Origin Assessment\n\n"
                f"- **Vantage Point:** Local interface `{local['primary_interface']}` on host `{local['hostname']}` (`{local['local_ip']}`).\n"
                f"- **Default Gateway:** Next-hop router `{local['gateway_ip'] or 'Unspecified'}` handles LAN egress.\n"
                f"- **Observed Flows:** {cap['total_flows']} flows across {cap['total_packets']} captured frames.\n"
                f"- **Top Destinations (by bytes):** {top}.\n\n"
                "**Attribution Note:** Outbound traffic reaches the internet through the gateway and the ISP. "
                "A public IP identifies an ISP allocation or point of presence, never a person's physical identity."
            )
        if "packet" in q or "capture" in q or "wireshark" in q:
            return (
                "### Packet Capture Forensics Summary\n\n"
                f"- **Captured Frames:** {cap['total_packets']} packets in the bounded memory ring buffer.\n"
                f"- **Active Flows:** {cap['total_flows']} bidirectional conversations tracked.\n"
                f"- **Protocol Mix (by flow):** {mix}.\n"
                f"- **Bytes Observed:** {analysis['total_bytes']}.\n"
                f"- **Capture Driver:** `{local['driver']}`.\n\n"
                f"**Limitations:** This summary counts decoded frames and flows only. Not performed: {NOT_PERFORMED}."
            )
        if "suspicious" in q or "anomaly" in q or "threat" in q:
            if analysis["sensitive"]:
                hits = "\n".join(f"  - `{s}`" for s in analysis["sensitive"])
                finding = f"- **Flows to commonly abused ports:**\n{hits}"
            else:
                watched = ", ".join(f"{p} ({n})" for p, n in SENSITIVE_PORTS.items())
                finding = (
                    f"- **Flows to commonly abused ports:** none among the {cap['total_flows']} observed flows "
                    f"(checked: {watched})."
                )
            return (
                "### Threat & Anomaly Triage\n\n"
                f"- **Flow Inspection:** {cap['total_flows']} active flows, {analysis['total_packets']} packets, "
                f"{analysis['total_bytes']} bytes.\n"
                f"- **Protocol Mix:** {mix}.\n"
                f"{finding}\n\n"
                "**Interpretation:** A port observation is a signal, not proof of compromise, and an empty list "
                f"is not evidence of a clean network. Not performed: {NOT_PERFORMED}."
            )
        return (
            "### MAP Network Intelligence Assessment\n\n"
            f"Analyzed query `{query}` against the active monitoring session.\n"
            f"- Host: `{local['hostname']}` (`{local['local_ip']}`)\n"
            f"- Network State: {cap['total_packets']} frames captured, {cap['total_flows']} flows, {mix}.\n"
            f"- Top Destinations: {top}.\n\n"
            "All observations are reproducible from the Packet Analyzer, Geolocation and Traffic Flow panels."
        )


map_ai_assistant = MapAiAssistant()
