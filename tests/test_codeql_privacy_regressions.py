"""Offline tests of the four CodeQL review fixes; no providers are contacted."""
import ast
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]


def test_delete_requests_are_not_in_assert_expressions():
    tree = ast.parse((ROOT / "tests/test_phone_api.py").read_text(encoding="utf-8"))
    method = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                  and node.name == "test_lookup_lifecycle")
    assert not any(isinstance(item, ast.Attribute) and item.attr == "delete"
                   for node in ast.walk(method) if isinstance(node, ast.Assert)
                   for item in ast.walk(node))


def test_provider_circuit_log_does_not_include_input():
    tree = ast.parse((ROOT / "core/phone/service.py").read_text(encoding="utf-8"))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and node.func.attr == "info"
             and node.args and isinstance(node.args[0], ast.Constant)
             and "circuit open" in str(node.args[0].value)]
    assert len(calls) == 1
    assert len(calls[0].args) == 1


def test_malformed_stored_json_is_omitted_and_not_logged():
    from core.phone.store import PhoneStore

    instance = MagicMock()
    conn = instance.db.get_connection.return_value.__enter__.return_value
    conn.execute.return_value.fetchone.return_value = {
        "portability_json": "not-json confidential fixture",
        "provider_summary": '{"status":"test"}',
    }
    with patch("core.phone.store.logger") as logger:
        result = PhoneStore.get_result(instance, "fixture")
        logger.warning.assert_called_once_with("Stored structured phone result is invalid; field omitted.")
    assert result["portability_json"] is None
    assert result["provider_summary"] == {"status": "test"}
