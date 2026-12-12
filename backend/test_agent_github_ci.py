import io
import json
import zipfile
from email.message import Message
from urllib.error import HTTPError

import pytest

from app.agent import github_ci
from app.agent.config import AgentSettings
from app.agent.github_ci import CIError, GitHubCI, extract_scan_files


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_extraction_only_takes_known_files_and_ignores_paths(tmp_path):
    archive = make_zip({"semgrep-results.json": b"{}", "../../evil.sh": b"x", "sub/gitleaks-results.json": b"[]", "random.txt": b"x"})
    dest = tmp_path / "out"
    assert extract_scan_files(archive, dest) == ["gitleaks-results.json", "semgrep-results.json"]
    assert sorted(p.name for p in dest.iterdir()) == ["gitleaks-results.json", "semgrep-results.json"]
    assert not (tmp_path / "evil.sh").exists() and not (tmp_path.parent / "evil.sh").exists()


def test_extraction_rejects_oversized_and_corrupt_archives(tmp_path, monkeypatch):
    monkeypatch.setattr(github_ci, "MAX_FILE_BYTES", 10)
    with pytest.raises(CIError, match="unexpectedly large"):
        extract_scan_files(make_zip({"semgrep-results.json": b"x" * 100}), tmp_path / "a")
    with pytest.raises(CIError, match="not a valid"):
        extract_scan_files(b"this is not a zip", tmp_path / "b")


def settings(tmp_path, token="ghp_secret_token_value", repo="owner/repo"):
    return AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", github_token=token, github_repository=repo, gemini_api_key="")


def test_configured_requires_token_and_valid_repo_slug(tmp_path):
    assert GitHubCI(settings(tmp_path), tmp_path).configured
    assert not GitHubCI(settings(tmp_path, token=""), tmp_path).configured
    assert not GitHubCI(settings(tmp_path, repo="not a slug"), tmp_path).configured


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body
    def read(self, n=-1):
        return self.body
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def fake_github(monkeypatch, archive: bytes):
    calls = []

    def fake_build_opener(*handlers):
        class Opener:
            def open(self, request, timeout=0):
                url = request.full_url
                calls.append((url, {k.lower(): v for k, v in request.header_items()}))
                if url.endswith("/workflows/agent-security.yml/runs?per_page=8"):
                    return FakeResponse(json.dumps({"workflow_runs": [{"id": 7, "status": "completed", "conclusion": "failure", "head_branch": "main",
                                                                      "head_sha": "abc123", "event": "push", "display_title": "t", "html_url": "https://github.com/o/r/actions/runs/7", "created_at": "2026-01-01T00:00:00Z"}]}).encode())
                if url.endswith("/actions/runs/7/artifacts"):
                    return FakeResponse(json.dumps({"artifacts": [{"id": 99, "name": "raw-scanner-results", "expired": False, "size_in_bytes": 100}]}).encode())
                if url.endswith("/actions/artifacts/99/zip"):
                    headers = Message()
                    headers["Location"] = "https://storage.example.net/signed-blob"
                    raise HTTPError(url, 302, "Found", headers, None)
                if url == "https://storage.example.net/signed-blob":
                    return FakeResponse(archive)
                raise AssertionError(f"unexpected URL {url}")
        return Opener()
    monkeypatch.setattr(github_ci, "build_opener", fake_build_opener)
    return calls


def test_download_follows_redirect_without_leaking_the_token(tmp_path, monkeypatch):
    calls = fake_github(monkeypatch, make_zip({"semgrep-results.json": b'{"results": []}'}))
    ci = GitHubCI(settings(tmp_path), tmp_path)
    runs = ci.list_runs()
    assert runs[0]["id"] == 7 and runs[0]["conclusion"] == "failure" and runs[0]["sha"] == "abc123"
    files = ci.download_results(7, tmp_path / "out")
    assert files == ["semgrep-results.json"] and (tmp_path / "out" / "semgrep-results.json").exists()
    api_calls = [h for url, h in calls if "api.github.com" in url]
    storage_calls = [h for url, h in calls if "storage.example.net" in url]
    assert all(h.get("authorization", "").startswith("Bearer ") for h in api_calls)
    assert storage_calls and all("authorization" not in h for h in storage_calls)           # token never reaches the storage host


def test_missing_or_expired_artifact_gives_a_plain_error(tmp_path, monkeypatch):
    fake_github(monkeypatch, b"")
    ci = GitHubCI(settings(tmp_path), tmp_path)
    monkeypatch.setattr(ci, "_get_json", lambda path, what: {"artifacts": [{"id": 1, "name": "raw-scanner-results", "expired": True}]})
    with pytest.raises(CIError, match="no scan results to import"):
        ci.download_results(7, tmp_path / "o")


def test_http_errors_are_translated_without_exposing_the_token(tmp_path, monkeypatch):
    def boom(*handlers):
        class O:
            def open(self, request, timeout=0):
                raise HTTPError(request.full_url, 401, "Unauthorized", Message(), None)
        return O()
    monkeypatch.setattr(github_ci, "build_opener", boom)
    with pytest.raises(CIError) as caught:
        GitHubCI(settings(tmp_path), tmp_path).list_runs()
    assert "invalid or expired" in str(caught.value) and "ghp_secret_token_value" not in str(caught.value)


def test_api_endpoints_when_github_is_not_connected(tmp_path):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from app.agent import api
    from app.agent.main import app
    from app.agent.memory import AgentMemory
    from app.agent.orchestrator import AgentOrchestrator
    s = AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", api_token="tok", github_token="", github_repository="", gemini_api_key="")
    api._state["orchestrator"] = AgentOrchestrator(s, AgentMemory(s.data_dir))
    c = TestClient(app)
    status = c.get("/api/ci/status").json()
    assert status["configured"] is False and status["runs"] == []
    assert c.post("/api/ci/import", json={}).status_code == 401                                 # needs the access key
    r = c.post("/api/ci/import", json={}, headers={"X-Agent-Token": "tok"})
    assert r.status_code == 409 and "not connected" in r.json()["detail"]
