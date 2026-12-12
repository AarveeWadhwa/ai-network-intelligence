"""Regression tests for: only one fix proposed, and the safe-copy test silently not running."""
import json
import subprocess
from pathlib import Path

import pytest

from app.agent.config import AgentSettings
from app.agent.fixer import FixGenerator
from app.agent.memory import AgentMemory
from app.agent.models import Category, Finding, PriorityScore, RunOptions, ScanReport, Severity, ToolRun
from app.agent.orchestrator import AgentOrchestrator
from app.agent.reasoning import ReasoningEngine
from app.agent.scope import apply_scope

pytestmark = pytest.mark.skipif(subprocess.run(["git", "--version"], capture_output=True).returncode != 0, reason="git required")


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@e.invalid", *a], cwd=cwd, capture_output=True, text=True, check=True)


def finding(i, file, line=1, cat=Category.SAST, rule="ainip.python.yaml-unsafe-load", sev=Severity.HIGH, **kw):
    return Finding(id=i, fingerprint=f"fp-{i}", tool="semgrep", category=cat, rule_id=rule, title=i, severity=sev, file=file,
                   line_start=line, line_end=line, **kw)


# ---------------------------------------------------------------- scope
def test_scope_drops_policy_ignored_and_gitignored_files(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / ".gitignore").write_text(".env\n")
    report = ScanReport(findings=[finding("keep", "app/main.py"), finding("fixture", "evaluation/vulnerable_samples/x.py"),
                                  finding("env", ".env", cat=Category.SECRET)], tools=[])
    report, excluded = apply_scope(report, {"ignore_paths": ["evaluation/vulnerable_samples/"]}, tmp_path)
    assert [f.id for f in report.findings] == ["keep"]
    assert excluded == {"policy_paths": 1, "git_ignored": 1} and report.summary["excluded"] == excluded


# ----------------------------------------------- AI plan must not drop fixes
class ShortPlanLLM:
    model, available, last_error = "stub", True, None
    def generate_json(self, system, prompt, max_tokens=0):
        return {"summary": "s", "remediations": [], "plan": {"order": ["f1"], "escalate": [{"finding_id": "f2", "reason": "rotate it"}], "rationale": "r"}}


def test_short_ai_plan_cannot_drop_fixable_findings():
    findings = [finding(f"f{i}", f"a{i}.py", line=1) for i in range(1, 6)]
    scores = [PriorityScore(finding_id=f.id, score=90 - i, priority="P0", factors=[]) for i, f in enumerate(findings)]
    result = ReasoningEngine(ShortPlanLLM()).analyze(findings, scores, [], {f.id for f in findings})
    assert result["plan"]["order"][0] == "f1"
    assert set(result["plan"]["order"]) == {f.id for f in findings}              # nothing dropped, even f2 (AI wanted extra care)
    assert result["plan"]["escalate"][0]["finding_id"] == "f2"


# ------------------------------------------- dependency fixers (pip + npm)
def _gen(tmp_path):
    return FixGenerator(AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "d", gemini_api_key=""), None)


def _dep(i, pkg, installed, fixed, file):
    return finding(i, file, line=None, cat=Category.DEPENDENCY, rule=f"CVE-{i}", package=pkg, installed_version=installed, fixed_version=fixed, cve=[f"CVE-{i}"])


def test_requirements_handles_exact_floor_and_bare_names(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.1\nrequests>=2.0  # http\nurllib3\nalready>=3.0\n")
    fs = [_dep("a", "flask", "2.0.1", "2.2.5", "requirements.txt"), _dep("b", "requests", "2.0", "2.31.0", "requirements.txt"),
          _dep("c", "urllib3", "1.25", "1.26.19", "requirements.txt"), _dep("d", "already", "2.0", "2.5", "requirements.txt")]
    proposals, _ = _gen(tmp_path).generate(fs, tmp_path)
    text = proposals[0].patched_text
    assert "flask==2.2.5" in text and "requests>=2.31.0  # http" in text and "urllib3>=1.26.19" in text and "already>=3.0" in text


def test_npm_direct_bump_and_transitive_override(tmp_path):
    fe = tmp_path / "frontend"
    fe.mkdir()
    (fe / "package.json").write_text(json.dumps({"dependencies": {"axios": "^0.21.0"}, "devDependencies": {"vite": "^5.4.12"}}, indent=2) + "\n")
    (fe / "package-lock.json").write_text("{}")
    fs = [_dep("a", "axios", "0.21.0", "0.21.2", "frontend/package-lock.json"),
          _dep("b", "esbuild", "0.21.5", "0.25.0", "frontend/package-lock.json"),
          _dep("c", "vite", "5.4.5", "5.4.10", "frontend/package-lock.json")]
    gen = _gen(tmp_path)
    assert all(gen.capability(f, tmp_path) == "deterministic" for f in fs[:2])
    proposals, skipped = gen.generate(fs, tmp_path)
    data = json.loads(proposals[0].patched_text)
    assert proposals[0].file == "frontend/package.json"
    assert data["dependencies"]["axios"] == "^0.21.2" and data["overrides"] == {"esbuild": "^0.25.0"}
    assert any("npm update vite" in s["reason"] for s in skipped)               # declared range already allows the fix


# --------------------------- the safe-copy test must run (and say why if not)
class StubOrchestrator(AgentOrchestrator):
    def scan(self, root, out_dir):
        findings = []
        for path in sorted(Path(root).rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if rel.startswith(".git"):
                continue
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if "yaml.load(" in line:
                    findings.append(Finding(id=f"S-{rel}-{n}", fingerprint=f"y|{rel}|{line.strip()}", tool="semgrep", category=Category.SAST,
                                            rule_id="ainip.python.yaml-unsafe-load", title="yaml", severity=Severity.HIGH, confidence="high",
                                            file=rel, line_start=n, line_end=n, snippet=line.strip(), cwe=["CWE-502"]))
        report = ScanReport(findings=findings, tools=[ToolRun(tool="semgrep", status="ok", finding_count=len(findings))])
        report.compute_summary()
        return report


@pytest.fixture()
def env(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("a.py", "b.py", "c.py"):
        (repo / name).write_text("import yaml\n\ndef load(s):\n    return yaml.load(s)\n")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"ignore_paths": ["fixtures/"]}))
    settings = AgentSettings(repo_root=repo, data_dir=tmp_path / "data", policy_path=policy, gemini_api_key="")
    return repo, StubOrchestrator(settings, AgentMemory(settings.data_dir))


def test_every_fixable_problem_gets_a_fix_across_files(env):
    repo, agent = env
    out = agent.run(RunOptions(autonomy="propose", run_scanners=True))
    assert {p["file"] for p in out["proposals"]} == {"a.py", "b.py", "c.py"}
    assert out["metrics"]["findings_targeted"] == 3


def test_uncommitted_edits_do_not_block_the_safe_copy_test(env):
    repo, agent = env
    (repo / "a.py").write_text("import yaml\n# my local edit\n\ndef load(s):\n    return yaml.load(s)\n")      # modified, uncommitted
    (repo / "new_untracked.py").write_text("import yaml\nx = yaml.load(s)\n")                                    # never committed
    out = agent.run(RunOptions(autonomy="remediate", run_scanners=True, create_pr=False))
    assert out["remediation"]["status"] == "tested" and out["verification"]["status"] == "verified"
    notes = " ".join(out["remediation"]["notes"])
    assert "a.py has uncommitted edits" in notes and "new_untracked.py is not committed" in notes
    assert out["pull_request"]["branch"] and out["approval"]["status"] == "pending"
    assert "# my local edit" in git(repo, "show", f"{out['pull_request']['branch']}:a.py").stdout
    assert "# my local edit" in (repo / "a.py").read_text() and "yaml.load(s)" in (repo / "a.py").read_text()   # your files untouched


def test_policy_ignored_fixtures_are_not_fixed_or_counted(env):
    repo, agent = env
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "vulnerable.py").write_text("import yaml\nyaml.load(s)\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "fixture")
    out = agent.run(RunOptions(autonomy="propose", run_scanners=True))
    assert all(not p["file"].startswith("fixtures/") for p in out["proposals"])
    assert out["excluded"]["policy_paths"] == 1 and out["metrics"]["total_findings"] == 3


def test_not_a_git_repo_explains_itself(tmp_path):
    (tmp_path / "svc.py").write_text("import yaml\nyaml.load(s)\n")
    settings = AgentSettings(repo_root=tmp_path, data_dir=tmp_path / "data", policy_path=tmp_path / "none.json", gemini_api_key="")
    out = StubOrchestrator(settings, AgentMemory(settings.data_dir)).run(RunOptions(autonomy="remediate", run_scanners=True))
    assert out["remediation"]["status"] == "not_a_repo" and "git init" in out["remediation"]["notes"][0]


def test_unverifiable_fix_is_kept_not_thrown_away_and_cannot_be_approved(env, monkeypatch):
    repo, agent = env
    real, calls = agent.scan, {"n": 0}
    def scan_then_lose_scanner(root, out_dir):
        calls["n"] += 1
        report = real(root, out_dir)
        if calls["n"] > 1:
            report.tools = [ToolRun(tool="semgrep", status="error", detail="crashed")]
        return report
    monkeypatch.setattr(agent, "scan", scan_then_lose_scanner)
    out = agent.run(RunOptions(autonomy="remediate", run_scanners=True, create_pr=False))
    assert out["verification"]["status"] == "skipped" and out["remediation"]["status"] == "unverified"
    assert out["approval"] is None and git(repo, "branch", "--list", "agent/fix-*").stdout.strip() != ""
    assert agent.memory.failed_attempts(out["report"]["findings"][0]["fingerprint"]) == 0   # not counted as a failed fix
