"""Static privacy and accessibility regressions; no credentials or network required."""
from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "web" / "static" / "index.html"


class _Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.fixture(scope="module")
def tags():
    parser = _Markup()
    parser.feed(HTML.read_text(encoding="utf-8"))
    parser.close()
    return parser.tags


def _by_id(tags, element_id, expected_tag):
    matches = [(tag, attrs) for tag, attrs in tags if attrs.get("id") == element_id]
    assert len(matches) == 1, f"Expected one element with id {element_id}"
    tag, attrs = matches[0]
    assert tag == expected_tag
    return attrs


@pytest.mark.parametrize("element_id", [
    "setApiKey", "agentFormApiKey", "modalApiKeySecret", "rotateNewSecret",
])
def test_credential_input_privacy(tags, element_id):
    attrs = _by_id(tags, element_id, "input")
    assert attrs.get("type") == "password"
    assert attrs.get("autocomplete") == "off"
    assert attrs.get("autocapitalize") == "none"
    assert attrs.get("spellcheck") == "false"


def test_login_password_autocomplete_preserved(tags):
    attrs = _by_id(tags, "authLoginPassword", "input")
    assert attrs.get("type") == "password"
    assert attrs.get("autocomplete") == "current-password"


def test_skip_navigation_target(tags):
    attrs = _by_id(tags, "mainViewport", "main")
    assert attrs.get("tabindex") == "-1"
    assert any(
        tag == "a"
        and "snmk-skip-link" in (attrs.get("class") or "").split()
        and attrs.get("href") == "#mainViewport"
        for tag, attrs in tags
    )


def test_integration_search_has_accessible_name(tags):
    attrs = _by_id(tags, "apiKeysSearchInput", "input")
    assert (attrs.get("aria-label") or "").strip()


@pytest.mark.parametrize("label", [
    "Close API key dialog", "Close credential rotation dialog",
])
def test_credential_dialog_close_buttons(tags, label):
    assert any(
        tag == "button" and attrs.get("type") == "button"
        and attrs.get("aria-label") == label
        for tag, attrs in tags
    )


def test_sqlite_sidecars_ignored(tmp_path):
    git = shutil.which("git")
    if git is None:
        pytest.skip("Git is required for ignore-rule verification")
    subprocess.run([git, "init", "-q", str(tmp_path)], check=True)
    shutil.copyfile(ROOT / ".gitignore", tmp_path / ".gitignore")
    empty_excludes = tmp_path / "empty-excludes"
    empty_excludes.touch()
    command = [git, "-c", f"core.excludesFile={empty_excludes}",
               "check-ignore", "--no-index", "-q", "--"]
    for suffix in ("db", "sqlite", "sqlite3"):
        for sidecar in ("journal", "wal", "shm"):
            result = subprocess.run(command + [f"sample.{suffix}-{sidecar}"],
                                    cwd=tmp_path, check=False)
            assert result.returncode == 0, f"Unignored {suffix}-{sidecar}"
    for name in ("ordinary.py", ".env.example"):
        result = subprocess.run(command + [name], cwd=tmp_path, check=False)
        assert result.returncode == 1, f"Expected unignored control: {name}"


@pytest.mark.parametrize("element_id", ["modalApiKeySecret", "rotateNewSecret"])
def test_credential_visibility_controls_have_accessible_names(tags, element_id):
    controls = [
        attrs for tag, attrs in tags
        if tag == "button" and attrs.get("aria-controls") == element_id
    ]
    assert len(controls) == 1
    assert controls[0].get("type") == "button"
    assert controls[0].get("aria-label") == "Show API key"


@pytest.mark.parametrize(("dialog_id", "title_id"), [
    ("apiKeyModal", "apiKeyModalTitle"),
    ("rotateKeyModal", "rotateKeyModalTitle"),
])
def test_credential_dialog_has_accessible_title(tags, dialog_id, title_id):
    dialog = _by_id(tags, dialog_id, "div")
    assert dialog.get("role") == "dialog"
    assert dialog.get("aria-labelledby") == title_id
    _by_id(tags, title_id, "h3")
