from core.integrations.base import normalize_health_result


def test_health_result_normalizes_unknown_failure_status():
    result = normalize_health_result({"success": False, "status": "weird", "message": "x" * 800})
    assert result["status"] == "FAILED"
    assert result["success"] is False
    assert len(result["message"]) == 500


def test_health_result_only_connected_is_success():
    result = normalize_health_result({"success": True, "status": "AUTHENTICATION_FAILED"})
    assert result["status"] == "AUTHENTICATION_FAILED"
    assert result["success"] is False


def test_health_result_defaults_success_to_connected():
    result = normalize_health_result({"success": True})
    assert result["status"] == "CONNECTED"
    assert result["success"] is True
