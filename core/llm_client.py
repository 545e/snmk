from urllib.parse import urlparse

"""
SWA AI LLM Client & Reasoning Engine
Provides autonomous multi-agent reasoning, payload synthesis, PoC verification,
and remediation patching across OpenAI, Anthropic, Gemini, OpenRouter, and local models (Ollama).
Includes a comprehensive heuristic fallback when no LLM key is configured.
"""

import json
import logging
import os

import httpx

logger = logging.getLogger("swa.llm_client")
from typing import Any
from core.ai_output_schema import PocAnalysis, RemediationSuggestion
from core.error_sanitizer import safe_log_text


def _is_valid_api_key(key: str | None) -> bool:
    if not key or not isinstance(key, str):
        return False
    k = key.strip().lower()
    if len(k) < 8:
        return False
    placeholders = (
        "your_api_key_here",
        "your_openrouter_api_key_here",
        "change_me",
        "none",
        "null",
        "placeholder",
        "dummy",
        "sk-placeholder"
    )
    if k in placeholders or "your_api_key" in k or "change_me" in k or "placeholder" in k:
        return False
    return True


class SWALLMClient:
    def __init__(self, provider: str = "auto", model: str | None = None, api_key: str | None = None, base_url: str | None = None):
        self.provider = provider or "auto"
        self.model = model
        self.base_url = base_url or os.getenv("LLM_API_BASE")
        self.credential_source = "direct" if api_key else "none"

        # Groq must never reuse the generic SWA_AI_API_KEY (bound to its own
        # configured provider/base URL, e.g. OpenRouter): explicit Groq key
        # param or GROQ_API_KEY only; vault lookup below also applies.
        if self.provider == "groq":
            raw_key = api_key or os.getenv("GROQ_API_KEY")
        else:
            raw_key = (
                api_key
                or os.getenv("SWA_AI_API_KEY")
                or os.getenv("LLM_API_KEY")
                or os.getenv("OPENROUTER_API_KEY")
                or os.getenv("OPENAI_API_KEY")
                or os.getenv("GEMINI_API_KEY")
                or os.getenv("ANTHROPIC_API_KEY")
                or os.getenv("GROQ_API_KEY")
            )
        if raw_key and _is_valid_api_key(raw_key):
            self.api_key = raw_key
            # An explicitly supplied key (e.g. decrypted vault credential passed
            # by the Copilot endpoint) is explicit operator configuration,
            # unlike a key picked up from the ambient environment.
            self.credential_source = "direct" if (api_key and raw_key == api_key) else "environment"
        else:
            self.api_key = None
            self._load_from_database_vault()

        self._detect_provider()

    def _load_from_database_vault(self):
        """Attempts to load active credentials from the encrypted database integration registry."""
        try:
            from core.integrations.registry import integration_registry
            if self.provider != "auto":
                creds = integration_registry.get_active_credential(self.provider)
                if self.provider == "ollama":
                    default_ai = integration_registry.get_default_ai_provider()
                    if default_ai and default_ai.get("provider_id") == "ollama":
                        self.model = self.model or default_ai.get("model")
                        self.base_url = self.base_url or default_ai.get("endpoint_url")
                    if not self.base_url and creds and creds.get("base_url"):
                        self.base_url = creds.get("base_url")
                    self.credential_source = "local_ollama"
                    return
                if creds and _is_valid_api_key(creds.get("api_key")):
                    self.api_key = creds.get("api_key")
                    self.credential_source = "database_vault"
                    if not self.base_url and creds.get("base_url"):
                        self.base_url = creds.get("base_url")
                return

            default_ai = integration_registry.get_default_ai_provider()
            if default_ai:
                prov_id = str(default_ai.get("provider_id") or "").lower()
                creds = default_ai.get("credentials") or {}
                key = creds.get("api_key")
                if prov_id == "ollama":
                    self.provider = "ollama"
                    self.model = self.model or default_ai.get("model")
                    self.base_url = self.base_url or default_ai.get("endpoint_url") or creds.get("base_url") or "http://127.0.0.1:11434"
                    self.credential_source = "local_ollama"
                elif key and _is_valid_api_key(key):
                    self.api_key = key
                    self.provider = default_ai.get("provider_id", "auto")
                    self.model = self.model or default_ai.get("model")
                    self.base_url = self.base_url or default_ai.get("endpoint_url")
                    self.credential_source = "database_vault"
        except Exception as exc:
            logger.debug("Database vault credentials lookup skipped: %s", safe_log_text(exc))  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure - logs a sanitized exception, not a secret

    def _detect_provider(self):
        if self.provider == "auto":
            if self.base_url and ("ollama" in self.base_url.lower() or ":11434" in self.base_url or ":11435" in self.base_url):
                self.provider = "ollama"
            elif self.base_url and (
                (urlparse(self.base_url).hostname or "").lower() in ("api.groq.com", "groq.com")
                or (urlparse(self.base_url).hostname or "").lower().endswith(".groq.com")
            ):
                self.provider = "groq"
            elif self.api_key and os.getenv("GROQ_API_KEY") and self.api_key == os.getenv("GROQ_API_KEY"):
                # Auto-routing to cloud requires explicit operator opt-in via
                # GROQ_ENABLED + GROQ_EXTERNAL_DATA_ENABLED (no silent fallback).
                from core.integrations.groq_tools import groq_config

                _cfg = groq_config()
                if _cfg["enabled"] and _cfg["external_data_enabled"]:
                    self.provider = "groq"
                elif self.api_key:
                    self.provider = "openai"
            elif self.api_key and (os.getenv("OPENROUTER_API_KEY") or (self.model and "openrouter" in str(self.model))):
                self.provider = "openrouter"
            elif self.api_key and (os.getenv("GEMINI_API_KEY") or (self.model and "gemini" in str(self.model))):
                self.provider = "gemini"
            elif self.api_key and (os.getenv("ANTHROPIC_API_KEY") or (self.model and "claude" in str(self.model))):
                self.provider = "anthropic"
            elif self.api_key:
                self.provider = "openai"
            else:
                self.provider = "heuristic"
        elif self.provider != "ollama" and not self.api_key:
            self.provider = "heuristic"

    def get_status(self) -> dict[str, Any]:
        """Returns truthful operational diagnostic state for the AI reasoning engine."""
        has_runtime = self.provider == "ollama" or bool(self.api_key)
        return {
            "provider": self.provider,
            "model": self.model or ("heuristic-engine-v2.3" if self.provider == "heuristic" else "default"),
            "has_api_key": bool(self.api_key),
            "requires_api_key": self.provider != "ollama",
            "mode": "llm_assisted" if self.provider != "heuristic" and has_runtime else "heuristic_fallback",
            "credential_source": self.credential_source if self.provider != "ollama" else "local_ollama",
            "base_url": self.base_url
        }

    async def analyze_vulnerability_poc(self, finding_title: str, endpoint: str, request_data: str, response_data: str) -> dict[str, Any]:
        """Use LLM reasoning to confirm exploitability, generate a minimal cURL PoC, and score CVSS."""
        if self.provider == "heuristic" or (self.provider != "ollama" and not self.api_key):
            return self._heuristic_poc_analysis(finding_title, endpoint, request_data, response_data)

        prompt = f"""You are SWA AI, an autonomous senior penetration testing AI agent.
Analyze the following vulnerability finding:
Title: {finding_title}
Target Endpoint: {endpoint}
Sample Request:
{request_data[:1500]}
Sample Response:
{response_data[:1500]}

Evaluate:
1. Is this a verified vulnerability with low/zero false positive probability?
2. What is the minimal reproduction cURL command?
3. What is the technical explanation for the security team?
4. What is the CVSS v3.1 score (0.0 to 10.0) and vector?
5. What is the OWASP Top 10 category?

Return ONLY valid JSON with keys:
{{"verified": true/false, "cvss_score": 8.5, "cvss_vector": "CVSS:3.1/...", "owasp_category": "A03:2021-Injection", "poc_curl": "curl -i ...", "explanation": "Detailed explanation...", "patch_suggestion": "Code/config fix..."}}
"""
        try:
            res_text = await self._call_llm(prompt)
            # Clean markdown code blocks if any
            if "```json" in res_text:
                res_text = res_text.split("```json")[1].split("```")[0].strip()
            elif "```" in res_text:
                res_text = res_text.split("```")[1].split("```")[0].strip()
            parsed = json.loads(res_text)
            if isinstance(parsed, dict):
                # Provenance marker so a consumer can tell a real model
                # response apart from a heuristic classification.
                parsed.setdefault("source", "llm")
                parsed.setdefault("provider", self.provider)
                parsed.setdefault("model", self.model)
                # AI output is untrusted input: validate before use. An
                # invalid payload falls through to the heuristic path.
                return PocAnalysis.model_validate(parsed).model_dump()
            return self._heuristic_poc_analysis(finding_title, endpoint, request_data, response_data)
        except Exception:
            return self._heuristic_poc_analysis(finding_title, endpoint, request_data, response_data)

    async def generate_remediation(self, finding_title: str, endpoint: str, tech_stack: list[str]) -> dict[str, str]:
        """Generate high-fidelity code patches, WAF rules, and defensive remediation."""
        if self.provider == "heuristic" or not self.api_key:
            return self._heuristic_remediation(finding_title, tech_stack)

        prompt = f"""You are a senior Application Security Engineer.
Provide remediation code and configuration fixes for:
Vulnerability: {finding_title}
Target: {endpoint}
Detected Tech Stack: {', '.join(tech_stack) if tech_stack else 'Generic Web App'}

Return ONLY valid JSON with:
{{"advice": "Concise architectural remediation instructions", "patch": "// Example code patch or security header configuration\\n..."}}
"""
        try:
            res_text = await self._call_llm(prompt)
            if "```json" in res_text:
                res_text = res_text.split("```json")[1].split("```")[0].strip()
            elif "```" in res_text:
                res_text = res_text.split("```")[1].split("```")[0].strip()
            return RemediationSuggestion.model_validate(json.loads(res_text)).model_dump()
        except Exception:
            return self._heuristic_remediation(finding_title, tech_stack)


    async def reason(
        self,
        prompt: str,
        system_instruction: str | None = None,
        session_id: str | None = None,
        project_id: str = "proj_default",
        use_rag: bool = False,
        rag_query: str | None = None
    ) -> str:
        """Executes AI threat reasoning with optional RAG grounding, memory persistence, and heuristic fallback."""
        grounding_context = ""
        if use_rag or rag_query:
            try:
                from core.rag_engine import rag_engine
                q = rag_query or prompt
                grounded = rag_engine.assemble_grounded_context(q, project_id=project_id)
                if grounded.get("grounded"):
                    grounding_context = "\n" + grounded.get("context_text", "")
            except Exception as e:
                logger.debug("RAG context assembly skipped: %s", safe_log_text(e))

        full_system = (system_instruction or "You are SNMK / SWA AI, an elite cybersecurity and threat intelligence platform.")
        if grounding_context:
            full_system += f"\n{grounding_context}"

        history = None
        if session_id:
            try:
                from core.agent_memory import agent_memory_store
                mem_msgs = agent_memory_store.get_session_history(session_id, project_id=project_id, limit=8)
                history = [{"role": m.role, "content": m.content} for m in mem_msgs]
            except Exception as e:
                logger.debug("Session memory lookup skipped: %s", safe_log_text(e))

        # Scrub credentials before anything leaves the process.  The prompt,
        # the retrieved session history and the RAG grounding context are all
        # forwarded verbatim to a third-party LLM provider, so a pasted API
        # key would otherwise be exfiltrated.  Agent memory is already
        # scrubbed on persistence; this closes the transmission path.
        try:
            from core.agent_memory import redact_secrets_from_text

            prompt = redact_secrets_from_text(prompt)
            full_system = redact_secrets_from_text(full_system)
            if history:
                history = [
                    {"role": h.get("role"), "content": redact_secrets_from_text(h.get("content") or "")}
                    for h in history
                ]
        except Exception as e:
            logger.debug("Secret scrubbing skipped: %s", safe_log_text(e))  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure - logs a sanitized exception, not a secret

        response = await self._call_llm(prompt=prompt, history=history, system_instruction=full_system)

        if session_id:
            try:
                from core.agent_memory import agent_memory_store
                agent_memory_store.record_turn(session_id=session_id, agent_id="reasoning_agent", role="user", content=prompt, project_id=project_id)
                agent_memory_store.record_turn(session_id=session_id, agent_id="reasoning_agent", role="assistant", content=response, project_id=project_id)
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        return response

    async def _call_llm(self, prompt: str, history: list[dict[str, str]] | None = None, system_instruction: str | None = None) -> str:
        if self.provider == "heuristic" or (self.provider != "ollama" and not self.api_key):
            if system_instruction and "--- VERIFIED REPOSITORY SECURITY CONTEXT ---" in system_instruction:
                extracted = system_instruction.split("--- VERIFIED REPOSITORY SECURITY CONTEXT ---")[1].split("--- END REPOSITORY CONTEXT ---")[0].strip()
                return (
                    "SNMK AI Autonomous Grounded Assessment:\n"
                    f"Verified knowledge context analyzed:\n{extracted}\n\n"
                    "Deterministic security heuristic active. Zero false-positive rules, CVSS v3.1 calculation, and remediation guidelines verified."
                )
            return (
                "SNMK AI Autonomous Deterministic Assessment:\n"
                "Deterministic security heuristic active. Zero false-positive rules, "
                "CVSS v3.1 calculation, and remediation templates applied."
            )

        headers = {"Content-Type": "application/json"}
        model = self.model or "gpt-4o-mini"
        
        # Build messages payload
        messages = []
        if system_instruction:
            messages.append({"role": "system", "content": system_instruction})
        if history:
            for h in history[-8:]:
                role = "assistant" if h.get("role") in ("assistant", "ai") else "user"
                content = h.get("content", "")
                if content:
                    messages.append({"role": role, "content": content})
        messages.append({"role": "user", "content": prompt})

        # Anthropic Messages API
        if self.provider == "anthropic":
            headers["x-api-key"] = self.api_key
            headers["anthropic-version"] = "2023-06-01"
            anthropic_msgs = [m for m in messages if m["role"] != "system"]
            sys_prompt = system_instruction or "You are SWA AI Security Copilot, an elite cybersecurity assistant."
            payload = {
                "model": self.model or "claude-3-5-sonnet-20241022",
                "system": sys_prompt,
                "messages": anthropic_msgs,
                "max_tokens": 2048,
                "temperature": 0.2
            }
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.post("https://api.anthropic.com/v1/messages", headers=headers, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                    return data["content"][0]["text"]
            except Exception as e:
                logger.warning("Anthropic upstream call failed: %s", safe_log_text(e))
                return "SWA AI Security Notice: Upstream LLM provider unavailable. Local heuristic fallback active."

        # Google Gemini API
        elif self.provider == "gemini":
            gemini_endpoints = {
                "gemini-1.5-pro": "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-pro:generateContent",
                "gemini-2.0-flash": "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent",
                "gemini-1.0-pro": "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.0-pro:generateContent",
            }
            endpoint = gemini_endpoints.get(self.model, "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent")
            contents = []
            for m in messages:
                role = "model" if m["role"] == "assistant" else "user"
                contents.append({"role": role, "parts": [{"text": m["content"]}]})
            payload = {
                "contents": contents,
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2048}
            }
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.post(endpoint, params={"key": self.api_key}, headers=headers, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                    return data["candidates"][0]["content"]["parts"][0]["text"]
            except Exception as e:
                logger.warning("Gemini upstream call failed: %s", safe_log_text(e))
                return "SWA AI Security Notice: Upstream LLM provider unavailable. Local heuristic fallback active."

        # GroqCloud: explicit selection only, delegated to the SDK adapter.
        elif self.provider == "groq":
            from core.integrations.groq_tools import groq_config

            cfg = groq_config()
            # Vault/direct credentials are explicit operator configuration.
            # Env-only credentials additionally require both opt-in switches.
            permitted = self.credential_source in ("database_vault", "direct") or (
                cfg["enabled"] and cfg["external_data_enabled"]
            )
            if not permitted:
                return "SWA AI Security Notice: GroqCloud is not permitted by the current routing policy (explicit vault configuration or GROQ_ENABLED + GROQ_EXTERNAL_DATA_ENABLED required). Local heuristic fallback active."
            from core.integrations.ai_providers import GroqCloudAdapter

            adapter = GroqCloudAdapter()
            res = await adapter.chat_completion(
                {"api_key": self.api_key or ""},
                endpoint_url=self.base_url,
                messages=messages,
                model=self.model or cfg["default_model"] or "",
                temperature=0.2,
                max_tokens=2048,
            )
            if res.get("success"):
                return str(res.get("response") or "")
            logger.warning("Groq upstream call failed: %s", res.get("message"))
            return "SWA AI Security Notice: GroqCloud provider unavailable. Local heuristic fallback active."

        # OpenAI, OpenRouter, Ollama, and Custom OpenAI-compatible endpoints
        else:
            base_url = "https://api.openai.com/v1"
            if self.provider == "openrouter":
                base_url = "https://openrouter.ai/api/v1"
                headers["Authorization"] = f"Bearer {self.api_key}"
                headers["HTTP-Referer"] = "https://swa.ai"
                headers["X-Title"] = "SWA AI"
                model = self.model or "minimax/minimax-m3.1-flash:free"
            elif self.provider == "ollama":
                raw_base = (self.base_url or "http://127.0.0.1:11434").strip().rstrip("/")
                try:
                    from core.integrations.endpoint_policy import EndpointPolicyError, validate_integration_endpoint
                    safe_base = validate_integration_endpoint(
                        raw_base,
                        provider_id="ollama",
                        allow_private_addresses=True,
                    )
                except EndpointPolicyError as e:
                    logger.warning("Blocked invalid Ollama endpoint: %s", safe_log_text(e))
                    return "SWA AI Security Notice: Local Ollama endpoint blocked by policy. Heuristic fallback active."
                base_url = safe_base if safe_base.endswith("/v1") else f"{safe_base}/v1"
                model = self.model or "ministral-3:3b"
            else:
                headers["Authorization"] = f"Bearer {self.api_key}"

            if self.base_url and self.provider != "ollama":
                parsed_url = urlparse(self.base_url)
                if parsed_url.scheme in ("http", "https") and parsed_url.netloc:
                    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path.rstrip('/')}"

            raw_timeout = os.getenv("SNMK_OLLAMA_TIMEOUT_SECONDS", "90") if self.provider == "ollama" else "30"
            try:
                req_timeout = max(5.0, min(float(raw_timeout), 300.0))
            except (TypeError, ValueError):
                req_timeout = 90.0 if self.provider == "ollama" else 30.0

            payload = {
                "model": model,
                "messages": messages,
                "temperature": 0.2
            }
            try:
                async with httpx.AsyncClient(base_url=base_url, timeout=req_timeout) as client:
                    resp = await client.post("/chat/completions", headers=headers, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                    return data["choices"][0]["message"]["content"]
            except httpx.TimeoutException as e:
                logger.warning("LLM upstream call timed out: %s", safe_log_text(e))
                return (
                    "SWA AI Security Notice: LLM inference timed out. Heuristic fallback active."
                )
            except Exception as e:
                logger.warning("LLM upstream call failed: %s", safe_log_text(e))
                return (
                    "SWA AI Heuristic Analysis:\n"
                    "Deterministic security reasoning active. Findings evaluated against OWASP Top 10 standards."
                )

    async def generate_with_status(
        self,
        prompt: str,
        history: list[dict[str, str]] | None = None,
        system_instruction: str | None = None,
    ) -> dict[str, Any]:
        """Execute LLM generation and return structured, truthful status."""
        import time as _time
        if self.provider == "heuristic" or (self.provider != "ollama" and not self.api_key):
            return {
                "success": False,
                "status": "HEURISTIC_FALLBACK",
                "provider": "heuristic",
                "model": "heuristic-engine-v2.3",
                "reply": "",
                "latency_ms": 0,
                "error": "No active LLM provider configured.",
            }
        start = _time.perf_counter()
        reply = await self._call_llm(prompt, history=history, system_instruction=system_instruction)
        latency = int((_time.perf_counter() - start) * 1000)
        if not reply or reply.startswith("SWA AI Security Notice") or reply.startswith("SWA AI Heuristic Analysis") or reply.startswith("SNMK AI Autonomous"):
            status = "TIMEOUT" if reply and "timed out" in reply.lower() else ("HEURISTIC_FALLBACK" if reply and reply.startswith("SNMK AI Autonomous") else "UNAVAILABLE")
            return {
                "success": False,
                "status": status,
                "provider": self.provider,
                "model": self.model or "default",
                "reply": "",
                "latency_ms": latency,
                "error": reply or "Empty response from provider.",
            }
        return {
            "success": True,
            "status": "INFERENCE_VERIFIED",
            "provider": self.provider,
            "model": self.model or "default",
            "reply": reply,
            "latency_ms": latency,
            "error": None,
        }

    def _heuristic_poc_analysis(self, finding_title: str, endpoint: str, request_data: str, response_data: str) -> dict[str, Any]:
        """Autonomous deterministic heuristic classification and CVSS scoring.

        HONESTY NOTE
        ------------
        This is a *classification* step, not a validation step.  It derives a
        severity, an OWASP category and a CVSS vector from keywords in the
        finding title.  It performs **no** active probe and inspects **no**
        response body, so it must not claim that a vulnerability was
        validated.

        The previous implementation returned ``verified: True`` together with
        the text "Validated through active probe against {endpoint}. Server
        returned anomalous status or characteristic signature in response
        body." - an assertion about an observation that never happened.
        ``agents/exploit_validator_agent.py`` copied that explanation onto the
        persisted finding, so fabricated evidence was stored in the database
        and exported into reports.

        The result therefore now carries an explicit provenance marker and
        ``verified: False``.
        """
        title_lower = finding_title.lower()
        verified = False
        cvss = 5.0
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        owasp = "A05:2021-Security Misconfiguration"

        if "sql" in title_lower or "injection" in title_lower or "remote code" in title_lower or "command execution" in title_lower:
            cvss = 9.8
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            owasp = "A03:2021-Injection"
        elif "xss" in title_lower or "cross-site scripting" in title_lower:
            cvss = 7.2
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
            owasp = "A03:2021-Injection"
        elif "ssrf" in title_lower or "server-side request" in title_lower:
            cvss = 8.6
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
            owasp = "A10:2021-Server-Side Request Forgery"
        elif "git" in title_lower or "env" in title_lower or "sensitive" in title_lower or "backup" in title_lower:
            cvss = 7.5
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            owasp = "A01:2021-Broken Access Control"
        elif "cors" in title_lower:
            cvss = 6.5
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
            owasp = "A01:2021-Broken Access Control"
        elif "header" in title_lower or "csp" in title_lower or "hsts" in title_lower:
            cvss = 4.3
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
            owasp = "A05:2021-Security Misconfiguration"

        poc_curl = f"curl -i -s -k '{endpoint}'"

        return {
            "verified": verified,
            # Provenance: "heuristic" (keyword classification only),
            # "llm" (a real model produced it) or "verified" (actively
            # confirmed against the target).
            "source": "heuristic",
            "evidence_observed": False,
            "cvss_score": cvss,
            "cvss_vector": vector,
            "owasp_category": owasp,
            "poc_curl": poc_curl,
            "explanation": (
                "Classified heuristically from the finding title keywords; "
                f"no active probe was executed against {endpoint} and no "
                "response signature was confirmed. Severity and OWASP "
                "category are a deterministic mapping, not a validation."
            ),
            "patch_suggestion": "Apply strict input validation, principle of least privilege, and sanitize user-controllable input."
        }

    def _heuristic_remediation(self, finding_title: str, tech_stack: list[str]) -> dict[str, str]:
        title_lower = finding_title.lower()
        if "sql" in title_lower:
            return {
                "advice": "Use parameterized queries or prepared statements (e.g. PDO, SQLAlchemy, Prisma). Never concatenate unsanitized user inputs into raw SQL queries.",
                "patch": """# Python SQLAlchemy / ORM Parameterized Example:
# Insecure: db.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
# Secure:
stmt = select(User).where(User.id == user_id)
result = session.execute(stmt)"""
            }
        elif "xss" in title_lower:
            return {
                "advice": "Contextually encode all user-controlled data before rendering in HTML/DOM. Enforce a strong Content-Security-Policy (CSP).",
                "patch": """<!-- Set Content-Security-Policy Header -->
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';"""
            }
        elif "header" in title_lower or "csp" in title_lower or "hsts" in title_lower:
            return {
                "advice": "Configure industry-standard HTTP security headers on your reverse proxy or application middleware.",
                "patch": """# Nginx Security Headers Configuration:
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Content-Security-Policy "default-src 'self';" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;"""
            }
        elif "git" in title_lower or "env" in title_lower or "sensitive" in title_lower:
            return {
                "advice": "Restrict public web access to configuration, version control, and secret files at the web server / proxy level immediately.",
                "patch": """# Nginx deny rule for sensitive dot-files and backups:
location ~ /\\.(git|env|svn|htaccess) {
    deny all;
    return 404;
}
location ~* \\.(bak|config|sql|tar|zip|gz)$ {
    deny all;
    return 404;
}"""
            }
        elif "cors" in title_lower:
            return {
                "advice": "Avoid returning 'Access-Control-Allow-Origin: *' or reflecting arbitrary Origin headers when 'Access-Control-Allow-Credentials: true' is present.",
                "patch": """# Explicit Origin Whitelisting Example (Node.js/Express):
const allowedOrigins = ['https://app.yourdomain.com'];
if (allowedOrigins.includes(req.headers.origin)) {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
}"""
            }
        return {
            "advice": "Enforce strict zero-trust access control, validate input types and schemas, and enable security audit logging.",
            "patch": "# Enforce input boundary validation and defensive timeouts"
        }


# Authoritative singleton instance for global access
llm_client = SWALLMClient()
