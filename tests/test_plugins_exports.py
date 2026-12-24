"""Isolated regression tests for CodeQL alert #1342 (plugins.__all__ explicit exports)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run_py(code: str, tmp_path: Path) -> None:
    env = {**os.environ, "SNMK_DB_PATH": str(tmp_path / "plugins_export_test.db")}
    subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, check=True, timeout=60)


def test_all_exports_defined_and_accessible(tmp_path):
    _run_py(
        """
import plugins
assert isinstance(plugins.__all__, list)
for name in plugins.__all__:
    assert hasattr(plugins, name), f"Missing export: {name}"
assert not hasattr(plugins, "__definitely_missing_attr__")
try:
    _ = getattr(plugins, "__definitely_missing_attr__")
    raise AssertionError("Expected AttributeError")
except AttributeError:
    pass
""",
        tmp_path,
    )


def test_import_orders_and_singleton_identity(tmp_path):
    _run_py(
        """
import sys
import plugins
from plugins import SecurityPluginManager as S1, plugin_manager as pm1
from plugins.plugin_manager import SecurityPluginManager as S2, plugin_manager as pm2
import plugins.plugin_manager
assert S1 is S2
assert pm1 is pm2
assert plugins.plugin_manager is pm2
assert "plugins.owasp_plugins" not in sys.modules
""",
        tmp_path,
    )


def test_submodule_first_import_order(tmp_path):
    _run_py(
        """
import sys
import plugins.plugin_manager
from plugins import plugin_manager as pm1
from plugins.plugin_manager import plugin_manager as pm2
import plugins
assert pm1 is pm2
assert plugins.plugin_manager is pm2
assert "plugins.owasp_plugins" not in sys.modules
""",
        tmp_path,
    )


def test_repeated_imports_keep_singleton(tmp_path):
    _run_py(
        """
import importlib
import plugins
first = plugins.plugin_manager
importlib.reload(plugins)
assert plugins.plugin_manager is first
""",
        tmp_path,
    )
