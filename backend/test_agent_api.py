import pytest

pytest.importorskip("httpx")                 # TestClient needs httpx; skipped on minimal CI installs
from fastapi.testclient import TestClient    # noqa: E402

from app.agent import api                    # noqa: E402
from app.agent.config import AgentSettings   # noqa: E402
from app.agent.main import app               # noqa: E402
from app.agent.memory import AgentMemory     # noqa: E402
from app.agent.orchestrator import AgentOrchestrator  # noqa: E402


def _client(tmp_path, token=""):
    settings = AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", api_token=token, gemini_api_key="")
    api._state["orchestrator"] = AgentOrchestrator(settings, AgentMemory(settings.data_dir))
    return TestClient(app)


def test_mutations_disabled_without_token_and_require_token_when_set(tmp_path):
    c = _client(tmp_path)
    assert c.post("/api/agent/runs", json={"run_scanners": True}).status_code == 503
    c = _client(tmp_path, token="s3cret-token")
    assert c.post("/api/agent/runs", json={"run_scanners": True}).status_code == 401
    assert c.post("/api/agent/runs", json={"run_scanners": True}, headers={"X-Agent-Token": "wrong"}).status_code == 401


def test_read_endpoints_and_scan_dir_traversal_blocked(tmp_path):
    c = _client(tmp_path, token="tok")
    assert c.get("/health").json()["status"] == "healthy"
    assert c.get("/api/findings").json()["findings"] == []
    assert c.get("/api/agent/status").json()["mutations_enabled"] is True
    bad = c.post("/api/agent/runs", json={"scan_dir": "/etc"}, headers={"X-Agent-Token": "tok"})
    assert bad.status_code == 400
    assert c.get("/api/agent/runs/../../etc").status_code in {404, 400}


def test_unknown_approval_rejected(tmp_path):
    c = _client(tmp_path, token="tok")
    r = c.post(
        "/api/approvals/APR-none/decision",
        json={"decision": "approve", "approver": "alice", "run_id": "run-test-unknown"},
        headers={"X-Agent-Token": "tok"},
    )
    assert r.status_code == 409
