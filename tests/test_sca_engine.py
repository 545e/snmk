"""
Tests for the SCA engine: real manifest parsing, honest unresolved versions,
CycloneDX SBOM output and confinement.
"""

import json

import pytest

from core.sca_engine import SCAEngine, SCAError


@pytest.fixture(autouse=True)
def allowed_root(tmp_path, monkeypatch):
    monkeypatch.setenv("SCA_ALLOWED_ROOTS", str(tmp_path))
    return tmp_path


def test_requirements_parsing_keeps_ranges_unresolved(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("django==4.2.7\nrequests>=2.31\n# comment\n")
    deps = SCAEngine.parse_file(str(req))
    by_name = {d["name"]: d for d in deps}
    assert by_name["django"]["version"] == "4.2.7"
    assert by_name["django"]["resolved"] is True
    assert by_name["django"]["purl"] == "pkg:pypi/django@4.2.7"
    assert by_name["requests"]["version"] is None
    assert by_name["requests"]["version_spec"] == ">=2.31"
    assert by_name["requests"]["resolved"] is False


def test_package_lock_parsing(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({
        "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/a/node_modules/lodash": {"version": "4.17.21"},
        }
    }))
    deps = SCAEngine.parse_file(str(lock))
    assert {d["version"] for d in deps} == {"4.17.20", "4.17.21"}
    assert all(d["ecosystem"] == "npm" for d in deps)


def test_pom_parsing(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text("""
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <dependencies>
        <dependency><groupId>org.apache.logging.log4j</groupId>
          <artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
      </dependencies>
    </project>""")
    deps = SCAEngine.parse_file(str(pom))
    assert deps == [{
        "ecosystem": "maven", "name": "org.apache.logging.log4j:log4j-core",
        "version": "2.14.1", "version_spec": None, "resolved": True,
        "purl": "pkg:maven/org.apache.logging.log4j:log4j-core@2.14.1",
        "source_file": str(pom.resolve()), "direct": None,
    }]


def test_inventory_and_sbom(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi==0.115.0\n")
    inventory = SCAEngine.inventory(str(tmp_path))
    assert inventory["total_dependencies"] == 1
    assert inventory["resolved_dependencies"] == 1

    sbom = SCAEngine.generate_sbom(str(tmp_path))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    component = sbom["components"][0]
    assert component["name"] == "fastapi"
    assert component["version"] == "0.115.0"
    assert component["purl"] == "pkg:pypi/fastapi@0.115.0"


def test_path_confinement(tmp_path, monkeypatch):
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("secret")
    with pytest.raises(SCAError):
        SCAEngine.parse_file(str(outside))


def test_scan_without_external_tools_never_invents_findings(tmp_path):
    import asyncio

    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    result = asyncio.run(SCAEngine.scan(str(tmp_path), run_external=False))
    assert result["total_findings"] == 0
    assert result["inventory"]["total_dependencies"] == 1
    assert result["tool_runs"] == []


def test_tool_status_is_real():
    tools = SCAEngine.tool_status()
    ids = {t["id"] for t in tools}
    assert {"osv-scanner", "trivy", "dependency-check", "snyk", "cyclonedx-py"} <= ids
    for tool in tools:
        assert isinstance(tool["installed"], bool)
        assert (tool["status"] == "READY") == tool["installed"]


def test_snyk_status_is_real(monkeypatch):
    # Deterministic: the auth probe is covered separately below.
    monkeypatch.setattr(SCAEngine, "_snyk_token_configured", lambda binary: (False, None))
    status = SCAEngine.snyk_status()
    assert status["tool"] == "snyk"
    assert isinstance(status["installed"], bool)
    assert status["authenticated"] is False
    if status["installed"]:
        assert status["status"] == "NOT_AUTHENTICATED"


def test_snyk_auth_prefers_env_token(monkeypatch):
    monkeypatch.setenv("SNYK_TOKEN", "test-token")
    assert SCAEngine._snyk_token_configured("snyk") == (True, "SNYK_TOKEN")


def test_snyk_auth_falls_back_to_cli_session(monkeypatch):
    monkeypatch.delenv("SNYK_TOKEN", raising=False)

    class FakeProc:
        def __init__(self, returncode, stdout=""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = ""

    def fake_run(command, **kwargs):
        if "config" in command:
            return FakeProc(0, "")
        if "whoami" in command:
            return FakeProc(0, '{"username":"tester"}')
        return FakeProc(1)

    monkeypatch.setattr("core.sca_engine.subprocess.run", fake_run)
    assert SCAEngine._snyk_token_configured("snyk") == (True, "snyk CLI session")


def test_snyk_test_never_runs_without_auth(monkeypatch, tmp_path):
    import asyncio

    monkeypatch.setattr(SCAEngine, "_find", staticmethod(lambda binary: None))
    unavailable = asyncio.run(SCAEngine.run_snyk_test(str(tmp_path)))
    assert unavailable["status"] == "NOT_INSTALLED"
    assert unavailable["findings"] == []

    monkeypatch.setattr(SCAEngine, "_find", staticmethod(lambda binary: "snyk"))
    monkeypatch.setattr(SCAEngine, "_snyk_token_configured", staticmethod(lambda binary: (False, None)))
    unauthenticated = asyncio.run(SCAEngine.run_snyk_test(str(tmp_path)))
    assert unauthenticated["status"] == "NOT_AUTHENTICATED"
    assert unauthenticated["executed"] is False
