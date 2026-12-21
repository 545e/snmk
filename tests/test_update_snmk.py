"""Offline updater checks using temporary repositories and a loopback-only server."""
import subprocess
import sys

import psutil
import pytest

import update_snmk as updater


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "ROOT", tmp_path)
    git = updater.git
    git("init", "-b", "main")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Test")
    git("config", "commit.gpgsign", "false")
    git("commit", "--allow-empty", "-m", "base")
    git("remote", "add", "origin", "https://github.com/545e/snmk.git")
    git("update-ref", "refs/remotes/origin/main", "HEAD")

    def offline(*args):
        if args[0] == "fetch":
            return ""
        return git(*args)

    monkeypatch.setattr(updater, "git", offline)
    return tmp_path


def test_updater_guards(repo):
    git = updater.git
    assert updater.prepare() == git("rev-parse", "HEAD")
    git("checkout", "-b", "feature")
    with pytest.raises(RuntimeError, match="Switch"):
        updater.prepare()
    git("checkout", "main")
    work = repo / "note.txt"
    work.write_text("unsaved")
    git("add", "note.txt")
    with pytest.raises(RuntimeError, match="local changes"):
        updater.prepare()
    assert work.read_text() == "unsaved"
    git("add", "note.txt")
    git("commit", "-m", "local")
    with pytest.raises(RuntimeError, match="unpublished"):
        updater.prepare()
    git("remote", "set-url", "origin", "https://example.invalid/545e/snmk")
    with pytest.raises(RuntimeError, match="origin"):
        updater.prepare()


def test_repair_preserves_private_files_and_edits(repo):
    git = updater.git
    source = repo / "source files" / "example [1].txt"
    source.parent.mkdir()
    source.write_text("original")
    git("add", "source files")
    git("commit", "-m", "tracked source")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    (repo / ".git/info/exclude").write_text(".env\n")
    private = [repo / ".env", repo / "local.db"]
    for path in private:
        path.write_bytes(b"local data")
    source.unlink()
    updater.synchronize(updater.prepare())
    assert source.read_text() == "original"
    assert all(path.read_bytes() == b"local data" for path in private)
    source.write_text("my work")
    with pytest.raises(RuntimeError, match="local changes"):
        updater.prepare()
    assert source.read_text() == "my work"
    source.unlink()
    git("add", "-u")
    with pytest.raises(RuntimeError, match="local changes"):
        updater.prepare()
    assert not source.exists()


def test_ignored_collision_stops_update(repo):
    git = updater.git
    git("checkout", "-b", "upstream")
    secret = repo / ".env"
    secret.write_text("incoming")
    git("add", "-f", ".env")
    git("commit", "-m", "incoming file")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("checkout", "main")
    (repo / ".git/info/exclude").write_text(".env\n")
    secret.write_text("private")
    target = updater.prepare()
    with pytest.raises(subprocess.CalledProcessError):
        updater.synchronize(target)
    assert secret.read_text() == "private"


def test_linked_worktree_lock(repo, monkeypatch):
    linked = repo.parent / (repo.name + " linked")
    updater.git("worktree", "add", "--detach", str(linked), "HEAD")
    try:
        with monkeypatch.context() as context:
            context.setattr(updater, "ROOT", linked.resolve())
            lock = updater.lock_path()
            assert lock.parent.parent == (repo / ".git" / "worktrees").resolve()
            assert lock.name == "snmk-update.lock"
            with lock.open("a+b"):
                assert lock.exists()
    finally:
        updater.git("worktree", "remove", str(linked))


def test_branch_change_after_fetch_stops_repair(repo):
    target = updater.prepare()
    updater.git("checkout", "-b", "other")
    with pytest.raises(RuntimeError, match="main"):
        updater.synchronize(target)


def test_foreign_pid_is_rejected(repo):
    (repo / ".swa.pid").write_text(str(psutil.Process().pid))
    with pytest.raises(RuntimeError, match="No process"):
        updater.current_server()


def test_update_and_restart(repo, monkeypatch):
    script = repo / "run.py"
    script.write_text(
        "import os, pathlib\n"
        "pathlib.Path('.swa.pid').write_text(str(os.getpid()))\n"
        "from http.server import BaseHTTPRequestHandler\n"
        "from socketserver import TCPServer\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200 if self.path == '/health/ready' else 404)\n"
        "        self.end_headers()\n"
        "server = TCPServer(('127.0.0.1', 0), Handler)\n"
        "pathlib.Path('.swa.pid.launch.pid').write_text(f'{os.getpid()} {server.server_address[1]}')\n"
        "server.serve_forever()\n"
    )
    git = updater.git
    git("add", "run.py")
    git("commit", "-m", "initial launcher")
    git("checkout", "-b", "incoming")
    (repo / "version.txt").write_text("updated")
    git("add", "version.txt")
    git("commit", "-m", "new version")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("checkout", "main")
    (repo / ".git/info/exclude").write_text("*.pid\n")
    opened = []
    monkeypatch.setattr(updater.webbrowser, "open", opened.append)
    child = subprocess.Popen([sys.executable, str(script)], cwd=repo)
    proc = psutil.Process(child.pid)
    launched = []
    original = subprocess.Popen

    def track(args, **kwargs):
        handle = original(args, **kwargs)
        if args[-1] == str(script):
            launched.append(handle)
        return handle

    monkeypatch.setattr(subprocess, "Popen", track)
    try:
        url = updater.ready(proc, timeout=60)
        assert url.startswith("http://127.0.0.1:") and url.endswith("/#/map")
        assert updater.current_server().is_running()
        with pytest.raises(RuntimeError, match="timed out"):
            updater.ready(proc, timeout=0)
        old = updater.current_server()
        updater.update()
        assert (repo / "version.txt").read_text() == "updated"
        assert not old.is_running()
        assert len(opened) == 1
        assert opened[0] == updater.ready(psutil.Process(launched[0].pid), timeout=5)
    finally:
        for handle in [child, *launched]:
            if handle.poll() is None:
                try:
                    for descendant in psutil.Process(handle.pid).children(recursive=True):
                        descendant.terminate()
                    handle.terminate()
                except psutil.NoSuchProcess:
                    handle.poll()
            handle.wait(timeout=10)


@pytest.mark.skipif(sys.platform != "win32", reason="Requires cmd.exe")
def test_windows_double_click(tmp_path):
    folder = tmp_path / "SNMK installation"
    folder.mkdir()
    launcher = folder / "Update-SNMK.bat"
    launcher.write_bytes((updater.ROOT / launcher.name).read_bytes())
    (folder / "update_snmk.py").write_text(
        "from pathlib import Path\nPath('started.txt').write_text('ok')\n"
    )
    subprocess.run(["cmd.exe", "/d", "/c", str(launcher)], cwd=tmp_path,
                   check=True, stdin=subprocess.DEVNULL, timeout=30)
    assert (folder / "started.txt").read_text() == "ok"
