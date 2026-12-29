"""GroqCloud integration tests (G01-G50 matrix, mocked SDK by default).

No live Groq inference is performed here: the adapter's client factory is
replaced with a fake. Live verification requires a real GROQ_API_KEY and
explicit owner approval (see 101-Groq-Test-Results.csv).
"""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from core.integrations.ai_providers import GroqCloudAdapter
from core.integrations.groq_tools import (
    ToolRejected,
    execute_readonly_tool,
    groq_config,
    validate_structured_output,
)
from core.integrations.registry import integration_registry
from core.ai_models import ai_model_manager
from core.llm_client import SWALLMClient
from web.server import app

client = TestClient(app)
DUMMY_KEY = "gsk_test_dummy_0123456789abcdef"


class AuthenticationError(Exception):
    pass


class RateLimitError(Exception):
    pass


class APITimeoutError(Exception):
    pass


class APIConnectionError(Exception):
    pass


class NotFoundError(Exception):
    pass


def _model(mid, active=True, ctx=8192):
    return SimpleNamespace(id=mid, owned_by="Meta", active=active, context_window=ctx)


class FakeModels:
    def __init__(self, behavior="ok"):
        self.behavior = behavior

    async def list(self):
        if self.behavior == "auth":
            raise AuthenticationError("401")
        if self.behavior == "ratelimit":
            raise RateLimitError("429")
        if self.behavior == "empty":
            return SimpleNamespace(data=[])
        return SimpleNamespace(data=[_model("test-groq-a"), _model("test-groq-b", ctx=131072)])


class FakeStream:
    def __init__(self, chunks):
        self._chunks = chunks
        self.closed = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self._chunks:
            raise StopAsyncIteration
        text = self._chunks.pop(0)
        return SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=text))])

    async def aclose(self):
        self.closed = True


class FakeCompletions:
    def __init__(self, behavior="ok"):
        self.behavior = behavior
        self.calls = []
        self.last_stream = None

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.behavior == "auth":
            raise AuthenticationError("401")
        if self.behavior == "ratelimit":
            raise RateLimitError("429")
        if self.behavior == "timeout":
            raise APITimeoutError("timeout")
        if self.behavior == "conn":
            raise APIConnectionError("refused")
        if self.behavior == "notfound":
            raise NotFoundError("404")
        if kwargs.get("stream"):
            self.last_stream = FakeStream(["SNMK ", "GROQ ", "VERIFIED"])
            return self.last_stream
        if self.behavior == "empty":
            return SimpleNamespace(choices=[], usage=None)
        if self.behavior == "toolcall":
            tc = SimpleNamespace(
                id="call_1",
                function=SimpleNamespace(name="get_model_status", arguments="{}"),
            )
            msg = SimpleNamespace(content="", tool_calls=[tc])
            return SimpleNamespace(
                choices=[SimpleNamespace(message=msg)],
                usage=SimpleNamespace(prompt_tokens=3, completion_tokens=1),
            )
        msg = SimpleNamespace(content="SNMK GROQ CONNECTION VERIFIED.", tool_calls=[])
        return SimpleNamespace(
            choices=[SimpleNamespace(message=msg)],
            usage=SimpleNamespace(prompt_tokens=5, completion_tokens=4),
        )


class FakeGroqClient:
    def __init__(self, behavior="ok"):
        self.models = FakeModels(behavior)
        self.chat = SimpleNamespace(completions=FakeCompletions(behavior))


def _adapter_with_fake(behavior="ok", monkeypatch=None, env_key=False):
    adapter = GroqCloudAdapter()
    fake = FakeGroqClient(behavior)
    adapter.client_factory = lambda *a, **k: fake  # noqa: ARG005 - test double
    return adapter, fake


def _run(coro):
    return asyncio.run(coro)


# --- G01-G11 registry / credential lifecycle ------------------------------

def test_g01_provider_registration():
    adapter = integration_registry.get_adapter("groq")
    assert adapter is not None and adapter.provider_id == "groq"
    providers = {p["provider_id"]: p for p in client.get("/api/integrations/providers").json()["providers"]}
    assert providers["groq"]["category"] == "ai_provider"
    assert providers["groq"]["keyless"] is False
    assert providers["groq"]["requires_credentials"] is True


def test_g03_missing_credential(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_ENABLED", "false")
    adapter = GroqCloudAdapter()
    res = _run(adapter.test_connection({}))
    assert res["status"] == "NOT_CONFIGURED" and res["success"] is False


def test_g04_dummy_invalid_credential():
    adapter, _ = _adapter_with_fake("auth")
    res = _run(adapter.test_connection({"api_key": DUMMY_KEY}))
    assert res["status"] == "AUTHENTICATION_FAILED"


def test_g05_g06_g07_g08_g09_g10_g11_credential_lifecycle():
    saved = integration_registry.save_integration(
        "groq", display_name="Groq Test Fixture",
        credentials={"api_key": DUMMY_KEY}, enabled=True, actor="test",
    )
    try:
        # G05 masking + G33 no secret exposure in serialized views
        fetched = integration_registry.get_integration(saved["id"])
        assert DUMMY_KEY not in str(fetched)
        assert fetched["masked_credentials"]["api_key"].startswith("gsk")
        # G11 persistence
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY
        # G07 rotation
        integration_registry.rotate_credential(saved["id"], {"api_key": DUMMY_KEY + "x"})
        assert integration_registry.get_active_credential("groq")["api_key"] == DUMMY_KEY + "x"
        # G09/G10 disable/enable
        integration_registry.toggle_integration(saved["id"], False)
        assert not integration_registry.get_active_credential("groq")
        integration_registry.toggle_integration(saved["id"], True)
        assert integration_registry.get_active_credential("groq")["api_key"]
    finally:
        # G08 removal
        assert integration_registry.delete_integration(saved["id"]) is True
    assert integration_registry.get_integration(saved["id"]) is None


# --- G12-G18 model discovery ----------------------------------------------

def test_g12_g14_model_discovery_success():
    adapter, _ = _adapter_with_fake("ok")
    res = _run(adapter.list_models({"api_key": DUMMY_KEY}, force=True))
    assert res["success"] is True
    assert [m["id"] for m in res["models"]] == ["test-groq-a", "test-groq-b"]
    assert res["models"][1]["context_window"] == 131072


def test_g13_empty_catalog():
    adapter, _ = _adapter_with_fake("empty")
    res = _run(adapter.list_models({"api_key": DUMMY_KEY}))
    assert res["success"] is True and res["models"] == []


def test_g14b_discovery_permission_error():
    adapter, _ = _adapter_with_fake("auth")
    res = _run(adapter.list_models({"api_key": DUMMY_KEY}))
    assert res["status"] == "AUTHENTICATION_FAILED"


def test_g15_g16_unsupported_or_removed_model():
    adapter, _ = _adapter_with_fake("notfound")
    res = _run(adapter.chat_completion({"api_key": DUMMY_KEY}, messages=[{"role": "user", "content": "hi"}], model="removed-model"))
    assert res["success"] is False and "not found" in res["message"].lower()


def test_g12b_discovery_upserts_cards_and_g17_g18_default(monkeypatch):
    monkeypatch.setenv("GROQ_ENABLED", "true")
    monkeypatch.setenv("GROQ_API_KEY", DUMMY_KEY)
    adapter = integration_registry.get_adapter("groq")
    fake = FakeGroqClient("ok")
    original_factory = adapter.client_factory
    adapter.client_factory = lambda *a, **k: fake  # noqa: ARG005
    prev_default = ai_model_manager.get_default_model()
    created_ids = []
    try:
        res = _run(ai_model_manager.discover_groq_models(force=True))
        assert res["success"] is True and res["upserted"] >= 2
        groq_models = [m for m in ai_model_manager.list_models() if m["provider"] == "groq"]
        created_ids = [m["id"] for m in groq_models]
        assert groq_models and groq_models[0]["status"] == "AVAILABLE"
        assert not any(m["is_default"] for m in groq_models), "discovery must not steal the default (G17)"
        # Explicit default selection persists, then restore the previous default.
        target = groq_models[0]
        ai_model_manager.set_default(target["id"])
        assert ai_model_manager.get_default_model()["id"] == target["id"]
    finally:
        adapter.client_factory = original_factory
        for mid in created_ids:
            ai_model_manager.delete_model(mid)
        if prev_default:
            ai_model_manager.set_default(prev_default["id"])


# --- G19-G27 copilot / chat / streaming / errors --------------------------

def test_g20_mocked_chat_completion():
    adapter, fake = _adapter_with_fake("ok")
    res = _run(adapter.chat_completion({"api_key": DUMMY_KEY}, messages=[{"role": "user", "content": "ping"}], model="test-groq-a"))
    assert res["success"] is True and res["status"] == "INFERENCE_VERIFIED"
    assert res["usage"]["requests"] >= 1 and res["usage"]["prompt_tokens"] == 5


def test_g21_g22_streaming_success_and_cancellation():
    adapter, fake = _adapter_with_fake("ok")

    async def collect_and_break():
        first = None
        async for item in adapter.chat_completion_stream(
            {"api_key": DUMMY_KEY}, messages=[{"role": "user", "content": "hi"}], model="test-groq-a"
        ):
            first = item
            break
        return first

    first = _run(collect_and_break())
    assert first == {"delta": "SNMK "}
    assert fake.chat.completions.last_stream.closed is True


def test_g23_timeout_g24_ratelimit_g25_unavailable():
    for behavior, expected in (("timeout", "UNREACHABLE"), ("ratelimit", "RATE_LIMITED"), ("conn", "UNREACHABLE")):
        adapter, _ = _adapter_with_fake(behavior)
        res = _run(adapter.chat_completion({"api_key": DUMMY_KEY}, messages=[{"role": "user", "content": "hi"}], model="test-groq-a"))
        assert res["status"] == expected, behavior
        assert DUMMY_KEY not in res["message"]


def test_g26_invalid_empty_response():
    adapter, _ = _adapter_with_fake("empty")
    res = _run(adapter.chat_completion({"api_key": DUMMY_KEY}, messages=[{"role": "user", "content": "hi"}], model="test-groq-a"))
    assert res["success"] is False and "empty" in res["message"].lower()


def test_g27_structured_output_validation():
    class Summary(BaseModel):
        title: str
        risk: str

    ok = validate_structured_output('{"title": "t", "risk": "low"}', Summary)
    assert ok.risk == "low"
    with pytest.raises(ValueError):
        validate_structured_output("not json", Summary)
    with pytest.raises(ValueError):
        validate_structured_output('{"title": 1}', Summary)


def test_g19_copilot_groq_selection(monkeypatch):
    async def fake_chat(self, creds, endpoint_url=None, **kwargs):
        return {"success": True, "status": "INFERENCE_VERIFIED", "provider": "groq",
                "model": kwargs.get("model"), "response": "SNMK GROQ CONNECTION VERIFIED.",
                "latency_ms": 1, "message": "ok"}

    monkeypatch.setattr(GroqCloudAdapter, "chat_completion", fake_chat)
    client_llm = SWALLMClient(provider="groq", model="test-groq-a", api_key=DUMMY_KEY)
    assert client_llm.provider == "groq"
    reply = _run(client_llm._call_llm("ping"))
    assert reply == "SNMK GROQ CONNECTION VERIFIED."


def test_g34_no_silent_cloud_fallback(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", DUMMY_KEY)
    monkeypatch.setenv("GROQ_ENABLED", "true")
    monkeypatch.setenv("GROQ_EXTERNAL_DATA_ENABLED", "false")
    called = {}

    async def fake_chat(self, creds, endpoint_url=None, **kwargs):
        called["yes"] = True
        return {"success": True, "response": "should not happen"}

    monkeypatch.setattr(GroqCloudAdapter, "chat_completion", fake_chat)
    # Env-only credential without external-data opt-in: blocked, no cloud call.
    env_client = SWALLMClient(provider="groq", model="test-groq-a")
    reply = _run(env_client._call_llm("ping"))
    assert "not permitted" in reply and not called.get("yes")
    # Auto mode must not silently route to Groq either.
    auto = SWALLMClient(provider="auto", model="test-groq-a")
    assert auto.provider != "groq"


# --- G28-G32 function calling / MCP / isolation ---------------------------

def test_g28_readonly_function_calling():
    res = _run(execute_readonly_tool("get_model_status", {}, role="operator"))
    assert "groq_configured" in res


def test_g29_unauthorized_function_rejection():
    with pytest.raises(ToolRejected):
        _run(execute_readonly_tool("run_shell", {"command": "whoami"}, role="admin"))
    with pytest.raises(ToolRejected):
        _run(execute_readonly_tool("get_model_status", {}, role="viewer"))
    with pytest.raises(ToolRejected):
        _run(execute_readonly_tool("get_model_status", {"unexpected": 1}, role="admin"))


def test_g30_mcp_disabled_by_default(monkeypatch):
    monkeypatch.delenv("GROQ_REMOTE_MCP_ENABLED", raising=False)
    assert groq_config()["remote_mcp_enabled"] is False


def test_g31_workspace_isolation_and_g35_g37_no_evidence_args():
    with pytest.raises(ToolRejected):
        _run(execute_readonly_tool("get_redacted_findings_summary", {"workspace": "other"}, role="operator", workspace="mine"))
    with pytest.raises(ToolRejected):
        _run(execute_readonly_tool("get_forensic_metadata_summary", {"gps": "1,2"}, role="operator", workspace="mine"))


def test_g28b_tool_calling_round_via_adapter(monkeypatch):
    monkeypatch.setenv("GROQ_TOOL_CALLING_ENABLED", "true")
    adapter, fake = _adapter_with_fake("toolcall")
    # Second round: fake returns plain content after seeing a tool message.
    original_create = fake.chat.completions.create
    calls = {"n": 0}

    async def seq_create(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return await original_create(**kwargs)
        msg = SimpleNamespace(content="Tool result received.", tool_calls=[])
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)

    fake.chat.completions.create = seq_create
    res = _run(adapter.chat_completion(
        {"api_key": DUMMY_KEY}, messages=[{"role": "user", "content": "status?"}],
        model="test-groq-a", tools_enabled=True, actor_role="operator",
    ))
    assert res["success"] is True and calls["n"] == 2


# --- G35-G38/G45-G47 defensive fixtures -----------------------------------

def test_g45_g47_redacted_summaries_are_count_only():
    res = _run(execute_readonly_tool("get_redacted_findings_summary", {}, role="operator", workspace="ws"))
    assert "total_findings" in res and "endpoint" not in str(res).lower()
    fres = _run(execute_readonly_tool("get_forensic_metadata_summary", {}, role="operator", workspace="ws"))
    assert "no evidence files are transmitted" in fres["note"].lower()


def test_g38_ollama_existing_functionality():
    status = SWALLMClient(provider="ollama", model="ministral-3:3b").get_status()
    assert status["provider"] == "ollama" and status["mode"] == "llm_assisted"


def test_g41_g42_g43_workspace_synchronization():
    providers = {p["provider_id"]: p for p in client.get("/api/integrations/providers").json()["providers"]}
    assert "groq" in providers  # API Keys workspace
    catalog = client.get("/api/ai-agents/models-catalog").json()
    assert "groq" in catalog  # agent/Copilot catalog
    models = client.get("/api/ai/models").json()["models"]
    assert all(m["provider"] != "groq" or m["model_id"] for m in models)  # AI Models workspace shape


def test_g33_no_secret_in_provider_listing():
    payload = client.get("/api/integrations/providers").text
    assert DUMMY_KEY not in payload
