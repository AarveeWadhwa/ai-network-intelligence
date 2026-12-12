#!/usr/bin/env python3
"""Evaluate the AI DevSecOps agent against the intentionally vulnerable corpus (Phase 6).

Usage (from repository root, with semgrep/gitleaks on PATH):
    python evaluation/evaluate.py [--use-gemini] [--manual-csv evaluation/manual_baseline.csv]

Measures: detection precision/recall/F1 per tool, false positives on decoys, remediation success,
regressions, agent autonomy vs human intervention, and (optionally) AI vs manual remediation time.
Nothing is hard-coded: every number comes from running the real pipeline.
"""
from __future__ import annotations

import argparse
import csv
import json
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.agent.config import AgentSettings                      # noqa: E402
from app.agent.memory import AgentMemory                        # noqa: E402
from app.agent.models import RunOptions                         # noqa: E402
from app.agent.orchestrator import AgentOrchestrator            # noqa: E402

SAMPLES = ROOT / "evaluation" / "vulnerable_samples"


def build_corpus(dest: Path) -> dict:
    """Copy the corpus into a fresh git repo and add the runtime-generated secret fixture."""
    for item in SAMPLES.iterdir():
        if item.is_file():
            shutil.copy(item, dest / item.name)
    fake_key = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    (dest / "runtime_secrets.py").write_text(
        '"""Generated at evaluation time; value is random and never valid."""\n'
        f'AWS_ACCESS_KEY_ID = "{fake_key}"\n', encoding="utf-8")
    truth = json.loads((dest / "ground_truth.json").read_text())
    git = lambda *a: subprocess.run(["git", *a], cwd=dest, capture_output=True, text=True, check=True)
    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("-c", "user.name=eval", "-c", "user.email=eval@example.invalid", "commit", "-q", "-m", "corpus")
    return truth


def line_of(path: Path, needle: str) -> int | None:
    for i, line in enumerate(path.read_text().splitlines(), 1):
        if needle in line:
            return i
    return None


def score_detection(report: dict, truth: dict, root: Path, trivy_ran: bool) -> dict:
    findings = report["findings"]
    planted = [p for p in truth["planted"] if trivy_ran or not p.get("needs_trivy")]
    skipped = [p["id"] for p in truth["planted"] if p.get("needs_trivy") and not trivy_ran]
    tp, fn, matched_ids = [], [], set()
    for p in planted:
        ln = line_of(root / p["file"], p["match"])
        hit = None
        for f in findings:
            if f["category"] == p["category"] and f["file"] == p["file"]:
                if p["category"] == "dependency":
                    if f.get("package") and p["match"].lower().startswith(f["package"].lower()):
                        hit = f
                elif ln and f["line_start"] and f["line_start"] <= ln <= (f["line_end"] or f["line_start"]):
                    hit = f
            if hit:
                break
        (tp if hit else fn).append(p["id"])
        if hit:
            matched_ids.add(hit["id"])
    decoy_lines = {(d["file"], line_of(root / d["file"], d["match"])) for d in truth["decoys"]}
    fp_decoy = [f["id"] for f in findings if (f["file"], f["line_start"]) in decoy_lines]
    unmatched = [f for f in findings if f["id"] not in matched_ids]
    fp_all = [f["id"] for f in unmatched if f["file"] in {d["file"] for d in truth["decoys"]}]
    precision = len(tp) / (len(tp) + len(fp_all)) if (tp or fp_all) else None
    recall = len(tp) / len(planted) if planted else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
    per_tool: dict[str, dict] = {}
    for tool in {f["tool"] for f in findings}:
        t_find = [f for f in findings if f["tool"] == tool]
        per_tool[tool] = {"findings": len(t_find), "true_positives": sum(1 for f in t_find if f["id"] in matched_ids),
                          "false_positives": sum(1 for f in t_find if f["id"] in fp_all)}
    return {"planted_evaluated": len(planted), "true_positives": tp, "false_negatives": fn, "not_evaluated_trivy_unavailable": skipped,
            "false_positives_on_decoys": fp_all, "decoys_total": len(truth["decoys"]), "precision": precision, "recall": recall,
            "f1": f1, "per_tool": per_tool, "unmatched_findings_elsewhere": len(unmatched) - len(fp_all)}


def manual_comparison(csv_path: Path | None, agent_seconds: float, fixed: int) -> dict | None:
    if not csv_path or not csv_path.exists():
        return None
    rows = list(csv.DictReader(csv_path.open()))
    minutes = [float(r["manual_minutes"]) for r in rows if r.get("manual_minutes")]
    if not minutes:
        return None
    manual = sum(minutes)
    return {"manual_total_minutes": manual, "manual_fixes_timed": len(minutes),
            "agent_total_minutes": round(agent_seconds / 60, 2), "agent_fixes": fixed,
            "agent_minutes_per_fix": round(agent_seconds / 60 / max(fixed, 1), 2),
            "manual_minutes_per_fix": round(manual / len(minutes), 2),
            "note": "Agent time excludes human review time; add your review minutes for a fair comparison."}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--use-gemini", action="store_true", help="use GEMINI_API_KEY from backend/.env (otherwise offline knowledge base)")
    ap.add_argument("--manual-csv", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=ROOT / "evaluation" / "results")
    args = ap.parse_args()

    work = Path(tempfile.mkdtemp(prefix="agent-eval-"))
    repo = work / "repo"
    repo.mkdir()
    truth = build_corpus(repo)
    base = AgentSettings(repo_root=repo, data_dir=work / "agent-data", policy_path=repo / "none.json", push_enabled=False)
    if not args.use_gemini:
        base = AgentSettings(repo_root=repo, data_dir=work / "agent-data", policy_path=repo / "none.json", gemini_api_key="", push_enabled=False)
    agent = AgentOrchestrator(base, AgentMemory(base.data_dir))

    t0 = time.perf_counter()
    observe = agent.run(RunOptions(autonomy="observe", run_scanners=True, trigger="evaluation"))
    detect_seconds = time.perf_counter() - t0
    trivy_ran = any(t["tool"] == "trivy" and t["status"] == "ok" for t in observe["report"]["tools"])
    detection = score_detection(observe["report"], truth, repo, trivy_ran)

    t1 = time.perf_counter()
    fix = agent.run(RunOptions(autonomy="remediate", run_scanners=True, create_pr=False, trigger="evaluation"))
    remediation_seconds = time.perf_counter() - t1
    v = fix.get("verification") or {}
    targeted, resolved = v.get("targeted", 0), len(v.get("resolved", []))
    detected = len(observe["report"]["findings"])
    human = len({e["finding_id"] for e in fix["human_actions"]})
    remediation = {
        "findings_detected": detected, "fixes_proposed": len(fix["proposals"]), "findings_targeted": targeted,
        "findings_resolved_verified": resolved, "remediation_success_rate": v.get("remediation_success_rate"),
        "regressions_introduced": len(v.get("introduced", [])), "verification_status": v.get("status"),
        "needs_human": human, "autonomous_resolution_rate": round(resolved / detected, 3) if detected else None,
        "human_intervention_rate": round(human / detected, 3) if detected else None,
        "pull_request_branch": (fix.get("pull_request") or {}).get("branch"),
        "approval_required": bool(fix.get("approval")),
        "engine": fix["engine"], "scan_seconds": round(detect_seconds, 1), "remediate_seconds": round(remediation_seconds, 1),
        "human_actions": fix["human_actions"],
    }
    result = {"tools": {t["tool"]: t["status"] for t in observe["report"]["tools"]}, "detection": detection,
              "remediation": remediation, "manual_vs_ai": manual_comparison(args.manual_csv, remediation_seconds, resolved)}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "evaluation_results.json").write_text(json.dumps(result, indent=2, default=str))
    (args.out / "sample_pr_description.md").write_text(
        Path(fix["pull_request"]["body_file"]).read_text() if fix.get("pull_request") else "No PR produced.")
    print(json.dumps(result, indent=2, default=str))
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
