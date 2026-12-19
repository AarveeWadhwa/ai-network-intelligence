"""Program behaviour analysis: detectors, real sandbox runs, policy gate, uploads and the new API pieces."""
import json
import sys
import time
from pathlib import Path

import pytest

from app.agent import programs as programs_module
from app.agent.behavior.detectors import detect
from app.agent.behavior.sandbox import Limits, SandboxUnavailable, analyze_program, choose_backend, find_entry
from app.agent.config import AgentSettings
from app.agent.memory import AgentMemory
from app.agent.normalizer import normalize_directory
from app.agent.programs import ProgramError, ProgramStore
from app.agent.scanners.parsers import parse_behavior
from app.agent.thresholds import evaluate_policy, load_policy

posix_only = pytest.mark.skipif(not sys.platform.startswith(("linux", "darwin")), reason="sandbox harness needs a POSIX system")


def samples(cpu=None, rss=None, procs=1, n=20, step=0.5):
    return [{"t": round((i + 1) * step, 2), "cpu": (cpu(i) if cpu else 1.0), "rss_mb": (rss(i) if rss else 10.0), "procs": procs} for i in range(n)]


# --------------------------------------------------------------- detectors
def test_detectors_flag_each_resource_abuse_pattern_and_stay_quiet_when_normal():
    quiet = detect({"exit_code": 0, "duration_s": 10, "peak_procs": 1}, samples(), {"memory_mb": 512})
    assert quiet == []
    cpu = detect({"duration_s": 10, "timed_out": True}, samples(cpu=lambda i: 99.0), {"memory_mb": 512})
    assert [(f["rule"], f["severity"]) for f in cpu] == [("cpu_sustained", "high")]
    leak = detect({"duration_s": 10}, samples(rss=lambda i: 20 + i * 12), {"memory_mb": 512})
    assert leak[0]["rule"] == "memory_growth" and leak[0]["severity"] == "high"
    bomb = detect({"duration_s": 10, "stderr_tail": "MemoryError"}, samples(rss=lambda i: 20 + i * 30), {"memory_mb": 512})
    assert bomb[0]["rule"] == "memory_exhaustion" and bomb[0]["severity"] == "critical"
    fork = detect({"duration_s": 10, "peak_procs": 61}, samples(), {"memory_mb": 512})
    assert fork[0]["rule"] == "process_explosion" and fork[0]["severity"] == "critical"
    crash = detect({"exit_code": 1, "duration_s": 1, "stderr_tail": "Traceback\nValueError: boom"}, samples(n=2), {"memory_mb": 512})
    assert crash[0]["rule"] == "crashed" and crash[0]["severity"] == "low" and "boom" in crash[0]["evidence"]


# -------------------------------------------------------------- entry + gating
def test_entry_detection_and_manifest(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "main.py").write_text("print(1)")
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "start.py").write_text("print(1)")
    (tmp_path / "b" / "program.json").write_text(json.dumps({"entry": "start.py"}))
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "x.py").write_text("print(1)")
    (tmp_path / "c" / "y.py").write_text("print(1)")
    assert find_entry(tmp_path / "a")[0] == "main.py" and find_entry(tmp_path / "b")[0] == "start.py" and find_entry(tmp_path / "c") is None


def test_local_execution_is_blocked_unless_explicitly_allowed(monkeypatch):
    monkeypatch.delenv("AGENT_ALLOW_LOCAL_EXEC", raising=False)
    with pytest.raises(SandboxUnavailable, match="AGENT_ALLOW_LOCAL_EXEC"):
        choose_backend("local")


# --------------------------------------------- real runs through the harness
@posix_only
def test_real_programs_are_measured_and_classified(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_ALLOW_LOCAL_EXEC", "true")
    progs = {"polite": "import time\nfor _ in range(6):\n    sum(range(100000)); time.sleep(0.3)\n",
             "hog": "x = 0\nwhile True:\n    x += 1\n",
             "bomb": "import time\nh = []\nwhile True:\n    h.append(bytearray(30*1024*1024)); time.sleep(0.05)\n"}
    verdicts = {}
    for name, code in progs.items():
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.py").write_text(code)
        r = analyze_program(folder, Limits(timeout_s=6, memory_mb=200), "local")
        assert r["executed"] and len(r["samples"]) >= 3
        verdicts[name] = {f["rule"]: f["severity"] for f in r["findings"]}
    assert verdicts["polite"] == {}
    assert verdicts["hog"].get("cpu_sustained") == "high"
    assert verdicts["bomb"].get("memory_exhaustion") == "critical"


@posix_only
def test_sandbox_does_not_leak_secrets_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_ALLOW_LOCAL_EXEC", "true")
    monkeypatch.setenv("GEMINI_API_KEY", "super-secret-value")
    (tmp_path / "main.py").write_text("import os\nprint('KEY=' + os.environ.get('GEMINI_API_KEY', 'absent'))\n")
    r = analyze_program(tmp_path, Limits(timeout_s=5), "local")
    assert "KEY=absent" in r["result"]["stdout_tail"] and "super-secret-value" not in json.dumps(r)


# ------------------------------------- findings, normaliser and the policy gate
def report_with(findings, name="hog"):
    return {"programs": [{"name": name, "path": f"submissions/{name}", "entry_path": f"submissions/{name}/main.py", "backend": "docker", "findings": findings}]}


def test_behavior_findings_flow_through_normaliser_and_fail_the_gate(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    bf = {"rule": "cpu_sustained", "severity": "high", "title": "Program keeps the processor busy", "description": "d", "evidence": "CPU stayed above 80%", "metrics": {}}
    (raw / "behavior-report.json").write_text(json.dumps(report_with([bf])))
    report = normalize_directory(raw, tmp_path)
    f = report.findings[0]
    assert (f.tool, f.category.value, f.rule_id, f.file) == ("sandbox", "behavior", "behavior.cpu_sustained", "submissions/hog/main.py")
    again = parse_behavior(report_with([bf]), tmp_path)[0]
    assert again.fingerprint == f.fingerprint                                              # stable identity across runs
    policy = load_policy(Path(__file__).resolve().parents[1] / "security-policy.json")
    result = evaluate_policy(report, policy, strict_tools=False)
    assert not result["passed"] and any("behavior" in v["rule"] for v in result["violations"])
    clean = normalize_directory(raw, tmp_path)
    clean.findings = []
    assert evaluate_policy(clean, policy, strict_tools=False)["passed"]


# ------------------------------------------------------------------ uploads
def store(tmp_path):
    return ProgramStore(AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", gemini_api_key=""))


def test_upload_is_off_by_default_and_validated_when_on(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENT_ALLOW_PROGRAM_UPLOAD", raising=False)
    s = store(tmp_path)
    assert s.capabilities()["upload_enabled"] is False
    with pytest.raises(ProgramError, match="switched off"):
        s.submit("x", "print(1)")
    monkeypatch.setenv("AGENT_ALLOW_PROGRAM_UPLOAD", "true")
    with pytest.raises(ProgramError, match="empty"):
        s.submit("x", "   ")
    with pytest.raises(ProgramError, match="larger"):
        s.submit("x", "a" * 300_000)
    with pytest.raises(ProgramError, match="Python and shell"):
        s.submit("x", "1", language="ruby")


@posix_only
def test_upload_runs_analysis_and_deletes_the_submitted_code(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_ALLOW_PROGRAM_UPLOAD", "true")
    monkeypatch.setenv("AGENT_ALLOW_LOCAL_EXEC", "true")
    monkeypatch.setattr(programs_module, "docker_usable", lambda: False)
    monkeypatch.setattr(programs_module, "Limits", lambda: Limits(timeout_s=6, memory_mb=200))
    monkeypatch.setattr("app.agent.behavior.sandbox.docker_usable", lambda: False)
    from app.agent.models import ScanReport
    monkeypatch.setattr(programs_module, "run_all_scanners", lambda *a, **k: ScanReport(tools=[]))   # static scanning has its own tests; keep this one fast
    s = store(tmp_path)
    ident = s.submit("../../evil name!", "x = 0\nwhile True:\n    x += 1\n")["id"]
    for _ in range(120):
        record = s.get(ident)
        if record and record["status"] != "running":
            break
        time.sleep(0.5)
    assert record["status"] == "done" and record["name"] == "evil name" and record["executed"] is True
    assert record["verdict"]["key"] == "suspicious" and record["counts"]["high"] >= 1
    assert any(f["rule_id"] == "behavior.cpu_sustained" for f in record["findings"])
    assert not (tmp_path / "d" / "submissions" / ident).exists()                           # submitted code is never kept
    assert any(i["id"] == ident for i in s.list())


# --------------------------------------------------------------------- API
def test_api_programs_trends_jobs_proxy_and_headers(tmp_path, monkeypatch):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from app.agent import api
    from app.agent.main import app
    import app.agent.main as agent_main
    from app.agent.orchestrator import AgentOrchestrator
    monkeypatch.delenv("AGENT_ALLOW_PROGRAM_UPLOAD", raising=False)
    monkeypatch.setattr(agent_main, "MONITOR_URL", "http://127.0.0.1:1")
    s = AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", api_token="tok", github_token="", github_repository="", gemini_api_key="")
    api._state["orchestrator"] = AgentOrchestrator(s, AgentMemory(s.data_dir))
    api._state["programs"] = None
    c = TestClient(app)
    caps = c.get("/api/programs/capabilities").json()
    assert caps["upload_enabled"] is False and "GitHub" in caps["upload_note"]
    assert c.post("/api/programs", json={"name": "a", "code": "print(1)"}).status_code == 401
    assert c.post("/api/programs", json={"name": "a", "code": "print(1)"}, headers={"X-Agent-Token": "tok"}).status_code == 409
    assert c.get("/api/programs").json() == [] and c.get("/api/programs/does-not-exist").status_code == 404
    assert c.get("/api/trends").json() == []
    assert c.get("/api/ci/runs/1/jobs").status_code == 409
    assert c.get("/monitor-api/secret").status_code == 404                                 # only /api and /health are forwarded
    assert c.get("/monitor-api/api/network/metrics").status_code == 502                    # monitor not running in this test
    h = c.get("/health").headers
    assert h["x-content-type-options"] == "nosniff" and "frame-ancestors 'none'" in h["content-security-policy"]


def test_trends_summarise_each_run(tmp_path):
    mem = AgentMemory(tmp_path / "d")
    mem.save_analysis("run-1", {"autonomy": "observe", "report": {"summary": {"total": 5, "by_severity": {"critical": 1, "high": 2, "medium": 2, "low": 0, "info": 0}}}, "verification": None})
    mem.save_analysis("run-2", {"autonomy": "remediate", "report": {"summary": {"total": 2, "by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0}}}, "verification": {"resolved": ["a", "b", "c"]}})
    trend = mem.run_trends()
    assert [t["total"] for t in trend] == [5, 2] and trend[-1]["resolved"] == 3 and trend[0]["critical"] == 1
