"""End-to-end agent workflow with a stub scanner (no external tools required, only git)."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from app.agent.approval import ApprovalError
from app.agent.config import AgentSettings
from app.agent.memory import AgentMemory
from app.agent.models import Category, Finding, RunOptions, ScanReport, Severity, ToolRun
from app.agent.orchestrator import AgentOrchestrator

pytestmark = pytest.mark.skipif(subprocess.run(["git", "--version"], capture_output=True).returncode != 0, reason="git required")


def _git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@e.invalid", *a], cwd=cwd, capture_output=True, text=True, check=True)


class StubOrchestrator(AgentOrchestrator):
    """Replaces real scanners with a deterministic regex 'scanner' so the loop is testable anywhere."""
    def scan(self, root, out_dir):
        findings = []
        for path in Path(root).rglob("*.py"):
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if "yaml.load(" in line:
                    rel = path.relative_to(root).as_posix()
                    findings.append(Finding(id=f"STUB-{n}", fingerprint=f"yaml|{rel}|{line.strip()}", tool="semgrep", category=Category.SAST,
                                            rule_id="ainip.python.yaml-unsafe-load", title="yaml", severity=Severity.HIGH, confidence="high",
                                            file=rel, line_start=n, line_end=n, snippet=line.strip(), cwe=["CWE-502"]))
        report = ScanReport(findings=findings, tools=[ToolRun(tool="semgrep", status="ok", finding_count=len(findings))])
        report.compute_summary()
        return report


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENT_ALLOW_MERGE", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "svc.py").write_text("import yaml\n\ndef load(s):\n    return yaml.load(s)\n")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    settings = AgentSettings(repo_root=repo, data_dir=tmp_path / "data", policy_path=tmp_path / "none.json", gemini_api_key="")
    return repo, StubOrchestrator(settings, AgentMemory(settings.data_dir))


def test_observe_changes_nothing_and_explains(env):
    repo, agent = env
    out = agent.run(RunOptions(autonomy="observe", run_scanners=True))
    assert out["metrics"]["total_findings"] == 1 and out["proposals"] == []
    assert "knowledge_base" in out["engine"] and next(iter(out["remediations"].values()))["fix_strategy"] == "auto"
    assert "yaml.load(s)" in (repo / "svc.py").read_text()


def test_propose_generates_diff_but_does_not_write(env):
    repo, agent = env
    out = agent.run(RunOptions(autonomy="propose", run_scanners=True))
    assert "yaml.safe_load(s)" in out["proposals"][0]["diff"]
    assert "yaml.load(s)" in (repo / "svc.py").read_text()


def test_remediate_uses_isolated_branch_verifies_and_requires_human_approval(env):
    repo, agent = env
    out = agent.run(RunOptions(autonomy="remediate", run_scanners=True, create_pr=False))
    assert out["verification"]["status"] == "verified" and out["verification"]["remediation_success_rate"] == 1.0
    branch = out["pull_request"]["branch"]
    assert branch.startswith("agent/fix-") and out["pull_request"]["dry_run"] is True
    # The developer's working tree and current branch are untouched; the fix lives on the agent branch.
    assert "yaml.load(s)" in (repo / "svc.py").read_text()
    assert "safe_load" in _git(repo, "show", f"{branch}:svc.py").stdout
    assert Path(out["pull_request"]["body_file"]).read_text().count("Reviewer checklist") == 1
    # Approval gate: the agent cannot approve itself; merge is blocked until a human approves AND merging is enabled.
    apr = out["approval"]["approval_id"]
    with pytest.raises(ApprovalError):
        agent.gate.decide(apr, "approve", "ai-agent")
    with pytest.raises(ApprovalError):
        agent.gate.assert_can_merge(apr)
    assert agent.gate.decide(apr, "approve", "alice").status == "approved"
    with pytest.raises(ApprovalError, match="disabled"):
        agent.gate.assert_can_merge(apr)
    actions = [a["action"] for a in agent.memory.list_actions(out["run_id"])]
    assert actions.index("verify_fixes") < actions.index("await_human_approval") < actions.index("approval_approved")


def test_failed_verification_discards_branch_and_memory_escalates(env, monkeypatch):
    repo, agent = env
    original_scan = agent.scan
    calls = {"n": 0}
    def flaky_scan(root, out_dir):                      # the fix "doesn't work": finding still present after the patch
        calls["n"] += 1
        if calls["n"] > 1:
            report = original_scan(repo, out_dir)
            return report
        return original_scan(root, out_dir)
    monkeypatch.setattr(agent, "scan", flaky_scan)
    out = agent.run(RunOptions(autonomy="remediate", run_scanners=True, create_pr=False))
    assert out["verification"]["status"] == "failed" and out["approval"] is None
    assert _git(repo, "branch", "--list", "agent/fix-*").stdout.strip() == ""        # branch deleted
    fp = out["report"]["findings"][0]["fingerprint"]
    assert agent.memory.failed_attempts(fp) == 1
    assert any(h["finding_id"] for h in out["human_actions"])


def test_memory_blocks_repeated_failed_fixes(env, monkeypatch):
    repo, agent = env
    fp = agent.scan(repo, repo).findings[0].fingerprint
    for run in ("r1", "r2"):
        agent.memory.save_fix(run, type("P", (), {"proposal_id": "P", "finding_ids": ["x"], "file": "svc.py", "strategy": "deterministic",
                                                    "description": "", "diff": ""})(), [fp], status="failed")
    out = agent.run(RunOptions(autonomy="propose", run_scanners=True))
    assert out["proposals"] == [] and any("failed verification" in h["reason"] for h in out["human_actions"])
