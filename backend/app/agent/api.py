"""REST API of the DevSecOps agent service.

Read endpoints are open (intended for the local dashboard / internal network). Every endpoint that
changes state requires the ``X-Agent-Token`` header to match AGENT_API_TOKEN; if no token is configured
those endpoints are disabled entirely (secure by default).
"""
from __future__ import annotations

import hmac
import json
import re
import shutil
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field

from app.agent.approval import ApprovalError
from app.agent.git_ops import GitError, GitOps
from app.agent.github_ci import BEHAVIOR_ARTIFACT, CIError, GitHubCI
from app.agent.memory import AgentMemory
from app.agent.models import Finding, RunOptions
from app.agent.orchestrator import AgentOrchestrator
from app.agent.programs import ProgramError, ProgramStore
from app.agent.runtime.service import runtime_incidents

router = APIRouter()
_state: dict[str, Any] = {"orchestrator": None, "lock": threading.Lock(), "runs": {}}
_main_sha_cache: dict[str, Any] = {"sha": None, "checked_at": 0.0}
_pr_base_cache: dict[str, Any] = {"run_id": None, "base_sha": None, "base_branch": None, "checked_at": 0.0}


def orchestrator() -> AgentOrchestrator:
    if _state["orchestrator"] is None:
        _state["orchestrator"] = AgentOrchestrator()
    return _state["orchestrator"]


def require_token(x_agent_token: str | None = Header(default=None)) -> None:
    expected = orchestrator().settings.api_token
    if not expected:
        raise HTTPException(503, "State-changing endpoints are disabled: set AGENT_API_TOKEN to enable them.")
    if not x_agent_token or not hmac.compare_digest(x_agent_token, expected):
        raise HTTPException(401, "Invalid or missing X-Agent-Token.")


class DecisionRequest(BaseModel):
    decision: str = Field(pattern="^(approve|reject)$")
    approver: str = Field(min_length=2, max_length=80)
    run_id: str = Field(min_length=3, max_length=64)
    comment: str | None = Field(default=None, max_length=500)


class RunBoundRequest(BaseModel):
    run_id: str = Field(min_length=3, max_length=64)


# ---------------------------------------------------------------- status
@router.get("/agent/status")
def status() -> dict[str, Any]:
    o = orchestrator()
    s = o.settings
    return {"llm": {"provider": "gemini", "model": s.gemini_model, "configured": o.llm.available},
            "autonomy_levels": ["observe", "propose", "remediate"],
            "push_enabled": s.push_enabled, "merge_enabled": s.merge_enabled,
            "mutations_enabled": bool(s.api_token),
            "scanners": {t: bool(shutil.which(t)) for t in ("semgrep", "gitleaks", "trivy")},
            "run_in_progress": _state["lock"].locked()}


# ------------------------------------------------------------------ runs
def _safe_scan_dir(value: str | None) -> str | None:
    if not value:
        return None
    s = orchestrator().settings
    resolved = Path(value).resolve()
    for allowed in (s.repo_root, s.data_dir):
        try:
            resolved.relative_to(allowed.resolve())
            return str(resolved)
        except ValueError:
            continue
    raise HTTPException(400, "scan_dir must be inside the repository or the agent data directory.")


def _safe_source_dir(value: str | None) -> str | None:
    if not value:
        return None
    root = Path(value).resolve()
    try:
        root.relative_to(orchestrator().settings.data_dir.resolve())
    except ValueError as error:
        raise HTTPException(400, "source_root must be inside the agent data directory.") from error
    if not (root / ".git").is_dir():
        raise HTTPException(400, "source_root must be a prepared GitHub source snapshot.")
    return str(root)


def _launch(options: RunOptions) -> dict[str, Any]:
    if not _state["lock"].acquire(blocking=False):
        raise HTTPException(409, "An agent run is already in progress.")
    run_id = f"run-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
    _state["runs"][run_id] = {"status": "running"}

    def work() -> None:
        try:
            orchestrator().run(options, run_id)
            _state["runs"][run_id] = {"status": "completed"}
        except Exception as error:                                   # noqa: BLE001
            _state["runs"][run_id] = {"status": "failed", "error": f"{type(error).__name__}: {str(error)[:200]}"}
        finally:
            _state["lock"].release()

    threading.Thread(target=work, name=run_id, daemon=True).start()
    return {"run_id": run_id, "status": "started"}


@router.post("/agent/runs", status_code=202, dependencies=[Depends(require_token)])
def start_run(options: RunOptions) -> dict[str, Any]:
    options.ci = None                                                # clients may not claim results came from GitHub
    options.source_root = None                                       # source snapshots are selected only by the GitHub import flow
    options.scan_dir = _safe_scan_dir(options.scan_dir)
    if options.autonomy not in {"observe", "propose", "remediate"}:
        raise HTTPException(422, "autonomy must be observe, propose or remediate")
    if not options.scan_dir and not options.run_scanners:
        raise HTTPException(422, "provide scan_dir or set run_scanners=true")
    return _launch(options)


@router.get("/agent/runs")
def list_runs(limit: int = Query(50, ge=1, le=200)) -> list[dict[str, Any]]:
    return orchestrator().memory.list_runs(limit)


@router.get("/agent/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"[\w\-]{3,64}", run_id):
        raise HTTPException(400, "invalid run id")
    mem = orchestrator().memory
    run = mem.get_run(run_id)
    if run is None:
        raise HTTPException(404, "run not found")
    return {"run": run, "actions": mem.list_actions(run_id), "fixes": mem.list_fixes(run_id),
            "analysis": mem.latest_analysis(run_id)}


# -------------------------------------------------------------- findings
def _enriched(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    scores, rems = analysis.get("scores", {}), analysis.get("remediations", {})
    out = []
    for f in analysis["report"]["findings"]:
        item = dict(f)
        item["priority"] = scores.get(f["id"], {}).get("priority")
        item["score"] = scores.get(f["id"], {}).get("score")
        item["score_factors"] = scores.get(f["id"], {}).get("factors", [])
        item["remediation"] = rems.get(f["id"])
        out.append(item)
    out.sort(key=lambda x: -(x.get("score") or 0))
    return out


@router.get("/findings")
def findings(severity: str | None = None, tool: str | None = None, run_id: str | None = None) -> dict[str, Any]:
    analysis = orchestrator().memory.latest_analysis(run_id)
    if not analysis:
        return {"run_id": None, "findings": [], "groups": [], "summary": {}, "policy": None, "message": "No agent run has completed yet."}
    items = _enriched(analysis)
    if severity:
        items = [i for i in items if i["severity"] == severity]
    if tool:
        items = [i for i in items if i["tool"] == tool]
    ci_meta = dict(analysis.get("ci") or {})
    if ci_meta and ci_meta.get("branch") == orchestrator().settings.base_branch and ci_meta.get("event") in {"push", "schedule"}:
        current_sha = _cached_latest_main_sha(_ci())
        if current_sha:
            ci_meta["latest_main_sha"] = current_sha
    elif ci_meta and ci_meta.get("event") == "pull_request":
        ci = _ci()
        current_sha = _cached_latest_main_sha(ci)
        if current_sha:
            ci_meta["latest_main_sha"] = current_sha
        cache_stale = time.monotonic() - _pr_base_cache["checked_at"] > 60
        if not ci_meta.get("base_sha") and (_pr_base_cache["run_id"] != ci_meta.get("run_id") or cache_stale):
            try:
                prs = ci.run_pull_requests(int(ci_meta["run_id"]))
                pr = next((p for p in prs if p.get("head_sha") == ci_meta.get("sha")), None)
                _pr_base_cache.update(run_id=ci_meta.get("run_id"), base_sha=(pr or {}).get("base_sha"),
                                      base_branch=(pr or {}).get("base_branch"), checked_at=time.monotonic())
            except (CIError, TypeError, ValueError):
                _pr_base_cache.update(run_id=ci_meta.get("run_id"), checked_at=time.monotonic())
        if _pr_base_cache["run_id"] == ci_meta.get("run_id"):
            ci_meta["base_sha"] = ci_meta.get("base_sha") or _pr_base_cache.get("base_sha")
            ci_meta["base_branch"] = ci_meta.get("base_branch") or _pr_base_cache.get("base_branch")
    return {"run_id": analysis["run_id"], "generated_at": analysis["generated_at"], "engine": analysis["engine"],
            "autonomy": analysis.get("autonomy"),
            "ai_summary": analysis["summary"], "summary": analysis["report"]["summary"], "tools": analysis["report"]["tools"],
            "policy": analysis["policy"], "groups": analysis["groups"], "plan": analysis["plan"], "metrics": analysis.get("metrics"),
            "verification": analysis.get("verification"), "pull_request": analysis.get("pull_request"),
            "remediation": analysis.get("remediation"), "ci": ci_meta or None, "excluded": analysis.get("excluded"), "review_notes": analysis.get("review_notes", {}),
            "human_actions": analysis.get("human_actions", []), "proposals": analysis.get("proposals", []), "findings": items}


@router.get("/trends")
def trends(limit: int = Query(30, ge=1, le=100)) -> list[dict[str, Any]]:
    return orchestrator().memory.run_trends(limit)


@router.get("/fixes")
def fixes(run_id: str | None = None) -> list[dict[str, Any]]:
    return orchestrator().memory.list_fixes(run_id)


@router.get("/actions")
def actions(run_id: str | None = None, limit: int = Query(200, ge=1, le=1000)) -> list[dict[str, Any]]:
    return orchestrator().memory.list_actions(run_id, limit)


# ------------------------------------------------------------- approvals
@router.get("/approvals")
def approvals() -> list[dict[str, Any]]:
    return [a.model_dump(mode="json") for a in orchestrator().memory.list_approvals()]


@router.post("/approvals/{approval_id}/decision", dependencies=[Depends(require_token)])
def decide(approval_id: str, body: DecisionRequest) -> dict[str, Any]:
    o = orchestrator()
    rec = o.memory.get_approval(approval_id)
    if rec is not None and rec.run_id != body.run_id:
        raise HTTPException(409, "This approval belongs to a different analysis. Refresh the page and review the current run.")
    if rec is not None:
        analysis = o.memory.latest_analysis(rec.run_id)
        if analysis and analysis.get("ci"):
            _ensure_ci_snapshot_current(analysis["ci"], _ci())
    try:
        return orchestrator().gate.decide(approval_id, body.decision, body.approver, body.comment).model_dump(mode="json")
    except ApprovalError as error:
        raise HTTPException(409, str(error)) from error


@router.post("/approvals/{approval_id}/merge", dependencies=[Depends(require_token)])
def merge(approval_id: str, body: RunBoundRequest) -> dict[str, Any]:
    o = orchestrator()
    try:
        rec = o.gate.assert_can_merge(approval_id)
    except ApprovalError as error:
        raise HTTPException(409, str(error)) from error
    if rec.run_id != body.run_id:
        raise HTTPException(409, "This pull request belongs to a different analysis. Refresh the page and review the current run.")
    analysis = o.memory.latest_analysis(rec.run_id)
    if analysis and analysis.get("ci"):
        _ensure_ci_snapshot_current(analysis["ci"], _ci())
    match = re.search(r"/pull/(\d+)", rec.pr_url or "")
    if not match:
        raise HTTPException(409, "No pull request exists for this approval (the run was a dry-run).")
    try:
        GitOps(o.settings, o.settings.repo_root).merge_pull_request(int(match.group(1)))
    except GitError as error:
        message = str(error)
        code = 409 if message.startswith("GitHub cannot merge") or "HTTP 405" in message else 502
        raise HTTPException(code, message) from error
    o.gate.mark_merged(rec)
    return rec.model_dump(mode="json")


# --------------------------------------------------------------- runtime
@router.get("/runtime/incidents")
def incidents(period_minutes: int = Query(60, ge=1, le=10080)) -> dict[str, Any]:
    analysis = orchestrator().memory.latest_analysis()
    found = [Finding(**f) for f in analysis["report"]["findings"]] if analysis else []
    return runtime_incidents(None, found, period_minutes)


# ------------------------------------------------------------ GitHub Actions
class ImportRequest(BaseModel):
    run_id: int | None = None
    autonomy: str = Field(default="observe", pattern="^(observe|propose)$")


def _ci() -> GitHubCI:
    o = orchestrator()
    return GitHubCI(o.settings, o.settings.repo_root)


def _latest_main_sha(ci: GitHubCI) -> str | None:
    # The branch ref is authoritative; Actions can lag behind a newly pushed main commit.
    return ci.branch_sha(ci.settings.base_branch)


def _cached_latest_main_sha(ci: GitHubCI) -> str | None:
    if time.monotonic() - _main_sha_cache["checked_at"] > 60:
        try:
            _main_sha_cache["sha"] = _latest_main_sha(ci)
        except CIError:
            pass
        _main_sha_cache["checked_at"] = time.monotonic()
    return _main_sha_cache["sha"]


def _ensure_ci_snapshot_current(ci_meta: dict[str, Any], ci: GitHubCI) -> None:
    """Prevent fixes, approval, or merge against a main snapshot that has since moved."""
    event = ci_meta.get("event")
    if ci_meta.get("branch") == ci.settings.base_branch and event in {"push", "schedule"}:
        checked_sha = ci_meta.get("sha")
    elif event == "pull_request":
        base_sha = ci_meta.get("base_sha")
        base_branch = ci_meta.get("base_branch")
        if not base_sha or not base_branch:
            try:
                prs = ci.run_pull_requests(int(ci_meta["run_id"]))
            except (CIError, KeyError, TypeError, ValueError) as error:
                raise HTTPException(409, "The pull-request base for this check could not be verified. Re-import a current check before requesting fixes.") from error
            pr = next((p for p in prs if p.get("head_sha") == ci_meta.get("sha")), None)
            base_sha = (pr or {}).get("base_sha")
            base_branch = (pr or {}).get("base_branch")
        if base_branch != ci.settings.base_branch:
            return
        checked_sha = base_sha
        if not checked_sha:
            raise HTTPException(409, "This pull-request check has no recorded base commit. Re-import a current check before requesting fixes.")
        ci_meta["base_sha"] = checked_sha
        ci_meta["base_branch"] = base_branch
    else:
        return
    latest_sha = _latest_main_sha(ci)
    if latest_sha and checked_sha and checked_sha != latest_sha:
        label = "main check" if event in {"push", "schedule"} else "pull-request check"
        raise HTTPException(
            409,
            f"This {label} is based on {checked_sha[:7]}, while main is now at {latest_sha[:7]}. "
            "Re-run the GitHub check against current main before requesting fixes.",
        )


@router.get("/ci/status")
def ci_status() -> dict[str, Any]:
    ci = _ci()
    base = {"configured": ci.configured, "repository": ci.slug or None, "has_token": bool(ci.token), "runs": [], "error": None}
    if not ci.configured:
        return base
    try:
        # Include enough recent runs that Dependabot PR checks cannot hide the latest main-branch check.
        base["runs"] = ci.list_runs(20)
        base["latest_main_sha"] = _latest_main_sha(ci)
    except CIError as error:
        base["error"] = str(error)
    return base


@router.get("/ci/runs/{run_id}/jobs")
def ci_jobs(run_id: int) -> dict[str, Any]:
    ci = _ci()
    if not ci.configured:
        raise HTTPException(409, "GitHub is not connected.")
    try:
        return {"jobs": ci.list_jobs(run_id)}
    except CIError as error:
        raise HTTPException(502, str(error)) from error


@router.post("/ci/import", status_code=202, dependencies=[Depends(require_token)])
def ci_import(body: ImportRequest) -> dict[str, Any]:
    ci = _ci()
    if not ci.configured:
        raise HTTPException(409, "GitHub is not connected. Set GITHUB_TOKEN and GITHUB_REPOSITORY in backend/.env and restart the assistant.")
    if _state["lock"].locked():
        raise HTTPException(409, "An agent run is already in progress.")
    try:
        runs = ci.list_runs(30)
        latest_main_sha = _latest_main_sha(ci)
        if body.run_id:
            run = next((r for r in runs if r["id"] == body.run_id), None)
        else:
            completed = [r for r in runs if r["status"] == "completed"]
            current_main = [r for r in completed if r.get("branch") == ci.settings.base_branch
                            and r.get("event") == "push" and r.get("sha") == latest_main_sha]
            run = max(current_main, key=lambda r: r.get("created_at") or "", default=None)
            if run is None:
                raise HTTPException(409, "The current main commit does not have a completed Agent Pipeline check yet. Wait for it to finish, then analyse it.")
        if run is None:
            raise HTTPException(404, "No finished GitHub check was found yet. Push a commit and wait for the workflow to finish.")
        if run["status"] != "completed":
            raise HTTPException(409, "That GitHub check is still running. Try again when it has finished.")
        _main_sha_cache.update(sha=latest_main_sha, checked_at=time.monotonic())
        changed_files = ci.changed_files(run)
        dest = orchestrator().settings.data_dir / "ci" / str(run["id"])
        files = ci.download_results(run["id"], dest)
        source_root = ci.download_source(run["sha"], dest / f"source-{run['sha'][:12]}")
        behavior = ci.download_results(run["id"], dest, BEHAVIOR_ARTIFACT, required=False)
    except CIError as error:
        raise HTTPException(502, str(error)) from error
    if behavior and (dest / "behavior-report.json").is_file():
        try:
            _programs().import_ci_report(json.loads((dest / "behavior-report.json").read_text()), {"run_id": run["id"], "sha": run["sha"], "branch": run["branch"], "url": run["url"]})
        except (ValueError, OSError):
            pass
    pull_request = next((p for p in run.get("pull_requests", []) if p.get("head_sha") == run["sha"]), None)
    options = RunOptions(autonomy=body.autonomy, scan_dir=str(dest), trigger="github-actions",
                         source_root=_safe_source_dir(str(source_root)),
                         ci={"run_id": run["id"], "sha": run["sha"], "branch": run["branch"], "url": run["url"], "event": run["event"],
                             "latest_main_sha": latest_main_sha, "files": files, "changed_files": changed_files,
                             "pull_request_number": pull_request.get("number") if pull_request else None,
                             "base_sha": pull_request.get("base_sha") if pull_request else None,
                             "base_branch": pull_request.get("base_branch") if pull_request else None})
    return {**_launch(options), "imported_files": files, "github_run": run}


@router.post("/ci/suggest-fixes", status_code=202, dependencies=[Depends(require_token)])
def ci_suggest_fixes(body: RunBoundRequest) -> dict[str, Any]:
    """Generate fix proposals only after a user asks, using the imported GitHub source snapshot."""
    o = orchestrator()
    analysis = o.memory.latest_analysis()
    if analysis and analysis.get("run_id") != body.run_id:
        raise HTTPException(409, "The selected analysis is no longer current. Refresh the page before asking for suggestions.")
    ci_meta = analysis.get("ci") if analysis else None
    if not ci_meta or not ci_meta.get("run_id") or not ci_meta.get("sha"):
        raise HTTPException(409, "Import a GitHub check before asking for fix suggestions.")
    if ci_meta.get("event") in {"pull_request", "push"} and not ci_meta.get("changed_files"):
        raise HTTPException(409, "The changed files for this GitHub check are unavailable. Re-import the check before requesting fixes.")
    _ensure_ci_snapshot_current(ci_meta, _ci())
    dest = o.settings.data_dir / "ci" / str(ci_meta["run_id"])
    if not any((dest / name).is_file() for name in ("semgrep-results.json", "gitleaks-results.json", "trivy-fs-results.json")):
        raise HTTPException(409, "The imported scan results are no longer available. Import this GitHub check again.")
    source_root = _safe_source_dir(str(dest / f"source-{ci_meta['sha'][:12]}"))
    options = RunOptions(autonomy="propose", scan_dir=str(dest), source_root=source_root,
                         trigger="github-actions-suggest-fixes", ci=ci_meta)
    return _launch(options)


@router.post("/ci/test-fixes", status_code=202, dependencies=[Depends(require_token)])
def ci_test_fixes(body: RunBoundRequest) -> dict[str, Any]:
    """Test fixes against the exact source tree for the currently displayed GitHub analysis."""
    o = orchestrator()
    analysis = o.memory.latest_analysis()
    if analysis and analysis.get("run_id") != body.run_id:
        raise HTTPException(409, "The selected analysis is no longer current. Refresh the page before testing fixes.")
    ci_meta = analysis.get("ci") if analysis else None
    if not ci_meta or not ci_meta.get("run_id") or not ci_meta.get("sha"):
        raise HTTPException(409, "Import a GitHub check before testing its fixes.")
    if ci_meta.get("event") in {"pull_request", "push"} and not ci_meta.get("changed_files"):
        raise HTTPException(409, "The changed files for this GitHub check are unavailable. Re-import the check before testing fixes.")
    _ensure_ci_snapshot_current(ci_meta, _ci())
    dest = o.settings.data_dir / "ci" / str(ci_meta["run_id"])
    scan_dir = dest
    source_root = dest / f"source-{ci_meta['sha'][:12]}"
    if not any((scan_dir / name).is_file() for name in ("semgrep-results.json", "gitleaks-results.json", "trivy-fs-results.json")):
        raise HTTPException(409, "The imported scan results are no longer available. Import this GitHub check again.")
    source_root = Path(_safe_source_dir(str(source_root)))
    options = RunOptions(autonomy="remediate", scan_dir=str(scan_dir), source_root=str(source_root),
                         create_pr=True, trigger="github-actions-safe-copy-test", ci=ci_meta)
    return _launch(options)


# ----------------------------------------------------------------- programs
class ProgramSubmission(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    code: str = Field(min_length=1, max_length=200_000)
    language: str = Field(default="python", pattern="^(python|shell)$")


def _programs() -> ProgramStore:
    o = orchestrator()
    if _state.get("programs") is None or _state["programs"].settings is not o.settings:
        _state["programs"] = ProgramStore(o.settings)
    return _state["programs"]


@router.get("/programs/capabilities")
def program_capabilities() -> dict[str, Any]:
    return _programs().capabilities()


@router.get("/programs")
def list_programs() -> list[dict[str, Any]]:
    return _programs().list()


@router.get("/programs/{ident}")
def get_program(ident: str) -> dict[str, Any]:
    record = _programs().get(ident)
    if record is None:
        raise HTTPException(404, "analysis not found")
    return record


@router.post("/programs", status_code=202, dependencies=[Depends(require_token)])
def submit_program(body: ProgramSubmission) -> dict[str, Any]:
    try:
        return _programs().submit(body.name, body.code, body.language)
    except ProgramError as error:
        raise HTTPException(409, str(error)) from error
