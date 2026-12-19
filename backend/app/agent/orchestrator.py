"""The autonomous DevSecOps agent loop.

observe   -> ingest, analyse, prioritise, explain (read-only)
propose   -> + generate validated patches (nothing written)
remediate -> + apply on an isolated branch, re-scan, verify, open PR, request human approval

At no autonomy level does the agent merge or deploy. Those need an explicit human approval.
"""
from __future__ import annotations

import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.agent.approval import ApprovalGate
from app.agent.config import AgentSettings, get_settings
from app.agent.correlation import correlate
from app.agent.deps import refresh_npm_lock
from app.agent.fixer import FixGenerator
from app.agent.git_ops import GitError, GitOps
from app.agent.llm import GeminiClient
from app.agent.memory import AgentMemory
from app.agent.models import Finding, RunOptions, ScanReport, ToolRun
from app.agent.normalizer import git_commit, normalize_directory, run_all_scanners
from app.agent.pr_body import build_pr_body
from app.agent.prioritizer import prioritize
from app.agent.scope import apply_scope
from app.agent.reasoning import ReasoningEngine
from app.agent.thresholds import evaluate_policy, load_policy
from app.agent.verifier import Verifier


class AgentOrchestrator:
    def __init__(self, settings: AgentSettings | None = None, memory: AgentMemory | None = None, llm: GeminiClient | None = None):
        self.settings = settings or get_settings()
        self.memory = memory or AgentMemory(self.settings.data_dir)
        self.llm = llm or GeminiClient(self.settings)
        self.fixer = FixGenerator(self.settings, self.llm)
        self.reasoning = ReasoningEngine(self.llm)
        self.gate = ApprovalGate(self.memory, self.settings)

    # ------------------------------------------------------------ scanning
    def scan(self, root: Path, out_dir: Path) -> ScanReport:
        registry = [r.strip() for r in os.getenv("AGENT_SEMGREP_REGISTRY", "").split(",") if r.strip()]
        return run_all_scanners(root, out_dir, self.settings.rules_dir, registry or None)

    # ----------------------------------------------------------------- run
    def run(self, options: RunOptions, run_id: str | None = None) -> dict[str, Any]:
        run_id = run_id or f"run-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        root = Path(options.source_root).resolve() if options.source_root else self.settings.repo_root
        mem = self.memory
        mem.start_run(run_id, options.autonomy, options.trigger,
                      (options.ci or {}).get("sha") or git_commit(root))
        steps: list[dict[str, Any]] = []
        timings: dict[str, float] = {}

        def act(action: str, target: str = "", outcome: str = "ok", **detail: Any) -> None:
            mem.record_action(run_id, action, target, outcome, detail)
            steps.append({"action": action, "target": target, "outcome": outcome, "detail": detail})

        started = time.perf_counter()
        payload: dict[str, Any] = {"run_id": run_id, "autonomy": options.autonomy, "steps": steps}
        try:
            # 1. ingest ------------------------------------------------
            t = time.perf_counter()
            if options.scan_dir:
                report = normalize_directory(Path(options.scan_dir), root)
                if options.ci and options.source_root:
                    report.commit = options.ci.get("sha") or report.commit
                    report.target = str(root)
                act("ingest_scan_results", options.scan_dir, "ok", findings=len(report.findings))
            elif options.run_scanners:
                report = self.scan(root, self.settings.data_dir / "scans" / run_id)
                act("run_scanners", str(root), "ok", tools={t_.tool: t_.status for t_ in report.tools}, findings=len(report.findings))
            else:
                raise ValueError("provide scan_dir (raw tool outputs) or set run_scanners=true")
            policy = load_policy(self.settings.policy_path)
            report, excluded = apply_scope(report, policy, root)
            if excluded["policy_paths"] or excluded["git_ignored"]:
                act("apply_scope", "", "ok", **excluded)
            timings["ingest"] = round(time.perf_counter() - t, 2)
            mem.record_findings_seen(run_id, report.findings)

            # 2. policy gate -------------------------------------------
            policy_result = evaluate_policy(report, policy, strict_tools=False)
            act("evaluate_policy", "security-policy.json", "passed" if policy_result["passed"] else "failed",
                violations=[v["message"] for v in policy_result["violations"]])

            # 3-5. correlate, prioritise, reason -----------------------
            groups = correlate(report.findings)
            act("correlate_findings", "", "ok", groups=len(groups))
            scores = prioritize(report.findings)
            act("prioritize_findings", "", "ok", p0=sum(s.priority == "P0" for s in scores), p1=sum(s.priority == "P1" for s in scores))

            by_id = {f.id: f for f in report.findings}
            capability = {f.id: self.fixer.capability(f, root) for f in report.findings}
            fixable = {i for i, c in capability.items() if c != "none"}
            history = [f"{by_id[i].rule_id} in {by_id[i].file}: {self.memory.failed_attempts(by_id[i].fingerprint)} earlier failed fix attempt(s)"
                       for i in by_id if self.memory.failed_attempts(by_id[i].fingerprint)]
            t = time.perf_counter()
            analysis = self.reasoning.analyze(report.findings, scores, groups, fixable, history)
            timings["reasoning"] = round(time.perf_counter() - t, 2)
            for fid, rem in analysis["remediations"].items():
                rem.fix_strategy = {"deterministic": "auto", "llm": "assisted", "none": "manual"}[capability.get(fid, "none")]
            act("reason_with_llm", analysis["engine"], "ok", planned=len(analysis["plan"]["order"]), escalated=len(analysis["plan"]["escalate"]))

            ai_review_notes = {e["finding_id"]: e["reason"] for e in analysis["plan"]["escalate"] if e["finding_id"] in by_id}
            escalations: list[dict[str, str]] = []
            escalated_ids: set[str] = set()
            for s in scores:
                if s.finding_id not in fixable and s.finding_id not in escalated_ids and s.priority in {"P0", "P1"}:
                    escalations.append({"finding_id": s.finding_id, "reason": "no safe automatic fix exists for this weakness class"})
                    escalated_ids.add(s.finding_id)

            payload.update({
                "generated_at": report.generated_at, "commit": report.commit, "report": report.model_dump(mode="json"),
                "policy": policy_result, "groups": [g.model_dump(mode="json") for g in groups],
                "scores": {s.finding_id: s.model_dump(mode="json") for s in scores},
                "remediations": {k: v.model_dump(mode="json") for k, v in analysis["remediations"].items()},
                "engine": analysis["engine"], "summary": analysis["summary"], "plan": analysis["plan"],
                "proposals": [], "skipped": [], "verification": None, "pull_request": None, "approval": None,
                "excluded": excluded, "remediation": {"status": "not_requested", "notes": []},
                "ci": ({**options.ci, "local_commit": git_commit(self.settings.repo_root),
                        "matches_local": bool(options.ci.get("sha") and options.ci.get("sha") == git_commit(self.settings.repo_root)),
                        "source_snapshot": bool(options.source_root)}
                       if options.ci else None),
            })

            # 6. propose fixes -----------------------------------------
            proposals = []
            if options.autonomy in {"propose", "remediate"}:
                candidates: list[Finding] = []
                changed_files = None
                if options.ci and options.ci.get("event") in {"pull_request", "push"}:
                    changed_files = {str(p).replace("\\", "/").removeprefix("./") for p in options.ci.get("changed_files", [])}

                def is_in_checked_change(finding: Finding) -> bool:
                    if changed_files is None:
                        return True
                    path = str(finding.file or "").replace("\\", "/")
                    if path.startswith("/"):
                        repo_name = self.settings.repo_root.name
                        marker = f"/{repo_name}/"
                        if marker not in path:
                            return False
                        path = path.rsplit(marker, 1)[-1]
                    return path.removeprefix("./") in changed_files

                for fid in analysis["plan"]["order"]:
                    f = by_id[fid]
                    if not is_in_checked_change(f):
                        continue
                    failures = self.memory.failed_attempts(f.fingerprint)
                    if failures >= self.settings.max_fix_attempts:
                        escalations.append({"finding_id": fid, "reason": f"{failures} earlier automatic fix attempt(s) failed verification; escalated to a human"})
                        act("skip_repeated_failure", fid, "escalated", failures=failures)
                        continue
                    candidates.append(f)
                candidates = candidates[: options.max_fixes]
                t = time.perf_counter()
                proposals, skipped = self.fixer.generate(candidates, root)
                timings["fix_generation"] = round(time.perf_counter() - t, 2)
                for s_ in skipped:
                    escalations.append({"finding_id": s_["finding_id"], "reason": s_["reason"]})
                proposed_ids = {i for p in proposals for i in p.finding_ids}
                # Findings the AI flagged for extra care stay visible (and get a note) but are still fixed when a safe fix exists.
                for fid, why in ai_review_notes.items():
                    if fid not in proposed_ids and fid not in {e["finding_id"] for e in escalations}:
                        escalations.append({"finding_id": fid, "reason": why})
                payload["review_notes"] = {fid: why for fid, why in ai_review_notes.items() if fid in proposed_ids}
                if not proposals:
                    payload["remediation"] = {"status": "no_fixes", "notes": ["The assistant found nothing it can safely fix automatically."]}
                for p in proposals:
                    self.memory.save_fix(run_id, p, [by_id[i].fingerprint for i in p.finding_ids])
                    act("propose_fix", p.file, "proposed", proposal_id=p.proposal_id, strategy=p.strategy,
                        findings=len(p.finding_ids), changed_lines=p.changed_lines)
                payload["proposals"] = [p.model_dump(mode="json") for p in proposals]
                payload["skipped"] = skipped

            # 7. remediate on an isolated branch -----------------------
            if options.autonomy == "propose" and proposals:
                payload["remediation"] = {"status": "not_requested", "notes": []}
            if options.autonomy == "remediate" and proposals:
                self._remediate(run_id, options, report, proposals, by_id, analysis, escalations, payload, act, timings, root)

            seen_h: set[tuple[str, str]] = set()
            payload["human_actions"] = []
            for e in escalations:
                key = (e["finding_id"], e["reason"])
                if key not in seen_h:
                    seen_h.add(key)
                    payload["human_actions"].append(e)
            fixed = len((payload.get("verification") or {}).get("resolved", []))
            attempted = len({i for p in proposals for i in p.finding_ids})
            payload["metrics"] = {
                "total_findings": len(report.findings), "auto_fixable": len(fixable), "proposed_fixes": len(proposals),
                "findings_targeted": attempted, "findings_resolved": fixed,
                "human_escalations": len(payload["human_actions"]), "timings_seconds": timings,
                "duration_seconds": round(time.perf_counter() - started, 2),
            }
            payload["status"] = "completed"
            mem.save_analysis(run_id, payload)
            mem.finish_run(run_id, "completed", {"findings": len(report.findings), "proposals": len(proposals), "resolved": fixed,
                                                 "policy_passed": policy_result["passed"], "engine": analysis["engine"]})
            act("run_completed", run_id, "ok")
            return payload
        except Exception as error:                                   # noqa: BLE001 - recorded, then surfaced
            message = f"{type(error).__name__}: {str(error)[:200]}"
            mem.record_action(run_id, "run_failed", run_id, "error", {"error": message})
            mem.finish_run(run_id, "failed", {"error": message})
            payload.update({"status": "failed", "error": message})
            raise

    # ----------------------------------------------------------- remediate
    def _remediate(self, run_id, options, report, proposals, by_id, analysis, escalations, payload, act, timings, root: Path) -> None:
        rem = payload["remediation"] = {"status": "started", "notes": [], "branch": None}
        git_root = self.settings.repo_root if options.source_root else root
        git = GitOps(self.settings, git_root)
        if not git.is_repo():
            rem.update(status="not_a_repo", notes=["This folder is not a git repository, so there is nowhere to make a safe copy. Run `git init` and make a first commit, then try again."])
            act("create_branch", "", "skipped", reason=rem["notes"][0])
            return
        base_sha = None
        if options.source_root and options.ci:
            base_sha = options.ci.get("sha")
            try:
                git.fetch_commit(base_sha)
                act("fetch_checked_commit", base_sha[:8], "ok")
            except GitError as error:
                rem.update(status="could_not_start", notes=[f"The checked GitHub commit could not be fetched for a mergeable branch: {error}."])
                act("fetch_checked_commit", str(base_sha or "")[:8], "error", error=str(error))
                return
        try:
            wt = git.create_worktree(run_id, base_sha)
        except GitError as error:
            rem.update(status="could_not_start", notes=[f"The safe copy could not be created: {error}. Make sure the project has at least one git commit."])
            act("create_branch", "", "error", error=str(error))
            return
        rem["branch"] = wt.branch
        act("create_branch", wt.branch, "ok", base=wt.base_sha[:8])
        keep_branch = False
        try:
            applied, rejected, warnings = git.apply_proposals(wt, proposals)
            rem["notes"] += warnings
            for r in rejected:
                act("apply_fix", r["proposal_id"], "rejected", reason=r["reason"])
                escalations.append({"finding_id": r["proposal_id"], "reason": r["reason"]})
                rem["notes"].append(f"A fix was not applied: {r['reason']}.")
            if not applied:
                rem["status"] = "nothing_applied"
                if not rem["notes"]:
                    rem["notes"].append("None of the fixes could be applied to the safe copy.")
                return
            for p in applied:
                self.memory.update_fix(run_id, p.proposal_id, status="applied", branch=wt.branch)
                act("apply_fix", p.file, "applied", proposal_id=p.proposal_id)
            for p in applied:
                if Path(p.file).name == "package.json":
                    lock_rel = Path(p.file).parent / "package-lock.json"
                    if (root / lock_rel).is_file() and not (wt.path / lock_rel).exists():
                        (wt.path / lock_rel).write_bytes((root / lock_rel).read_bytes())      # uncommitted lock file
                        rem["notes"].append(f"{lock_rel.as_posix()} is not committed to git yet, so it was copied into the safe copy.")
                    ok, message = refresh_npm_lock(wt.path / Path(p.file).parent)
                    act("refresh_lockfile", p.file, "ok" if ok else "error", detail=message)
                    if not ok:
                        rem["notes"].append(message + ".")
            fixed_ids = sorted({i for p in applied for i in p.finding_ids})
            commit_sha = git.commit(wt, f"fix(security): remediate {len(fixed_ids)} finding(s) [{run_id}]\n\nAutomated change by the AI DevSecOps Agent. Requires human review.")
            act("commit", wt.branch, "ok", sha=commit_sha[:8])

            t = time.perf_counter()
            verifier = Verifier(lambda path: self.scan(path, self.settings.data_dir / "scans" / f"{run_id}-after"))
            touched = {p.file for p in applied} | {str(Path(p.file).parent / "package-lock.json").removeprefix("./") for p in applied if Path(p.file).name == "package.json"}
            verification = verifier.verify(report, {by_id[i].fingerprint for i in fixed_ids}, touched, wt.path,
                                           os.getenv("AGENT_TEST_COMMAND"), options.run_tests)
            timings["verification"] = round(time.perf_counter() - t, 2)
            payload["verification"] = verification.model_dump(mode="json")
            act("verify_fixes", wt.branch, verification.status, detail=verification.detail)
            fp_to_id = {by_id[i].fingerprint: i for i in fixed_ids}

            if verification.status in {"verified", "partial", "skipped"}:
                keep_branch = True
                if verification.status != "skipped":
                    self.memory.mark_resolved(verification.resolved)
                for p in applied:
                    self.memory.update_fix(run_id, p.proposal_id, status={"verified": "verified", "partial": "partial", "skipped": "unverified"}[verification.status],
                                           verification_json=verification.model_dump(mode="json"))
                pr_url = None
                body = build_pr_body(run_id, applied, by_id, analysis["remediations"], verification, analysis["engine"], escalations, rem["notes"])
                pr_dir = self.settings.data_dir / "pull_requests"
                pr_dir.mkdir(parents=True, exist_ok=True)
                (pr_dir / f"{run_id}.md").write_text(body, encoding="utf-8")
                prefix = {"partial": "PARTIAL ", "skipped": "UNVERIFIED "}.get(verification.status, "")
                title = f"[{prefix}AI security fix] {len(fixed_ids)} finding(s) remediated"
                expected_base = None
                base_branch = self.settings.base_branch
                if options.ci and options.ci.get("event") == "push" and options.ci.get("branch") == base_branch:
                    expected_base = options.ci.get("sha")
                elif options.ci and options.ci.get("event") == "pull_request" and options.ci.get("base_branch") == base_branch:
                    expected_base = options.ci.get("base_sha")
                if options.create_pr and git.remote_enabled and expected_base:
                    try:
                        current_base = git.branch_sha(base_branch)
                        stale_reason = None if current_base == expected_base else (
                            f"Main moved from {expected_base[:7]} to {(current_base or 'unknown')[:7]} while fixes were being tested. "
                            "Re-import the current check and test again."
                        )
                    except GitError as error:
                        stale_reason = f"Could not confirm the current main commit before opening a pull request: {error}."
                    if stale_reason:
                        rem.update(status="stale_check")
                        rem["notes"].append(stale_reason)
                        payload["pull_request"] = {"branch": wt.branch, "url": None, "title": title, "dry_run": True,
                                                   "body_file": str(pr_dir / f"{run_id}.md")}
                        payload["approval"] = None
                        act("create_pull_request", wt.branch, "skipped", reason=stale_reason)
                        return
                if options.create_pr and git.remote_enabled:
                    try:
                        git.push(wt)
                        pr = git.create_pull_request(wt.branch, title, body)
                        pr_url = pr["url"]
                        act("create_pull_request", wt.branch, "ok", url=pr_url, number=pr["number"])
                        for p in applied:
                            self.memory.update_fix(run_id, p.proposal_id, status="pr_open", pr_url=pr_url)
                    except GitError as error:
                        act("create_pull_request", wt.branch, "error", error=str(error))
                else:
                    act("create_pull_request", wt.branch, "dry_run",
                        reason="remote disabled (AGENT_PUSH_ENABLED/GITHUB_TOKEN not set); PR description saved locally",
                        body_file=str(pr_dir / f"{run_id}.md"))
                payload["pull_request"] = {"branch": wt.branch, "url": pr_url, "title": title, "dry_run": pr_url is None,
                                           "body_file": str(pr_dir / f"{run_id}.md")}
                if verification.status == "verified":
                    rem["status"] = "tested"
                    if options.source_root and not pr_url:
                        rem["notes"].append("This GitHub source snapshot was tested locally. No branch was pushed, so there is no GitHub pull request to approve or merge.")
                        payload["approval"] = None
                        act("await_human_approval", wt.branch, "skipped", reason="source snapshot was not pushed to GitHub")
                    else:
                        rec = self.gate.request(run_id, "merge", pr_url, wt.branch, verification.status)
                        payload["approval"] = rec.model_dump(mode="json")
                        act("await_human_approval", rec.approval_id, "pending")
                elif verification.status == "partial":
                    rem["status"] = "tested_partially"
                    rem["notes"].append(verification.detail + ".")
                    escalations += [{"finding_id": fp_to_id.get(fp, fp), "reason": "fix did not resolve this finding; human follow-up needed"} for fp in verification.remaining]
                else:
                    rem["status"] = "unverified"
                    rem["notes"].append(verification.detail + " The changes are kept on the safe copy, but nobody can approve them until a re-check succeeds.")
            else:
                rem["status"] = "reverted"
                rem["notes"].append(f"The re-scan did not pass ({verification.detail}), so the changes were thrown away.")
                for p in applied:
                    self.memory.update_fix(run_id, p.proposal_id, status="reverted", verification_json=verification.model_dump(mode="json"))
                act("revert_fixes", wt.branch, "reverted", reason=verification.detail)
                escalations += [{"finding_id": i, "reason": f"automatic fix rejected by verification ({verification.status}): {verification.detail}"} for i in fixed_ids]
        finally:
            git.remove_worktree(wt, delete_branch=not keep_branch)
