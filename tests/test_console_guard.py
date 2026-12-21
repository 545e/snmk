"""Console-window guard: children must stay hidden when the parent has no console."""
import os
import subprocess

import pytest

import core.console_guard as guard


def test_noop_off_windows(monkeypatch):
    if os.name == "nt":
        pytest.skip("POSIX-only branch")
    assert guard.hide_child_consoles() is False


def test_noop_when_parent_has_console(monkeypatch):
    monkeypatch.setattr(guard, "_parent_has_console", lambda: True)
    assert guard.hide_child_consoles() is False


@pytest.mark.skipif(os.name != "nt", reason="CREATE_NO_WINDOW is Windows-only")
def test_children_get_create_no_window_without_console(monkeypatch):
    monkeypatch.setattr(guard, "_parent_has_console", lambda: False)
    monkeypatch.delattr(subprocess, "_snmk_console_guard", raising=False)
    monkeypatch.setattr(subprocess.Popen, "__init__", subprocess.Popen.__init__)

    seen: dict = {}
    original_init = subprocess.Popen.__init__

    def spy(self, *args, **kwargs):
        seen.update(kwargs)
        return original_init(self, *args, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", spy)

    assert guard.hide_child_consoles() is True
    assert guard.hide_child_consoles() is True  # idempotent

    subprocess.run(["cmd", "/d", "/c", "exit 0"], check=True)
    flags = seen.get("creationflags", 0)
    assert flags & subprocess.CREATE_NO_WINDOW


@pytest.mark.skipif(os.name != "nt", reason="CREATE_NO_WINDOW is Windows-only")
def test_explicit_creationflags_are_preserved(monkeypatch):
    monkeypatch.setattr(guard, "_parent_has_console", lambda: False)
    monkeypatch.delattr(subprocess, "_snmk_console_guard", raising=False)
    monkeypatch.setattr(subprocess.Popen, "__init__", subprocess.Popen.__init__)

    seen: dict = {}
    original_init = subprocess.Popen.__init__

    def spy(self, *args, **kwargs):
        seen.update(kwargs)
        return original_init(self, *args, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", spy)
    guard.hide_child_consoles()

    explicit = subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.run(["cmd", "/d", "/c", "exit 0"], creationflags=explicit, check=True)
    assert seen.get("creationflags") == explicit
