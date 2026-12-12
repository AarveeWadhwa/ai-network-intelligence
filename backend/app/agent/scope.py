"""Decide which findings belong to the agent's job.

The agent should only analyse and fix *your* project code. Findings are left out when they are in
  * paths the policy marks as ignored (intentionally vulnerable fixtures, tests), or
  * files git ignores (for example a local .env that is never committed).
Excluded findings are counted and reported, never silently dropped.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from app.agent.models import ScanReport


def _git_lines(repo_root: Path, args: list[str], stdin: str | None = None) -> list[str] | None:
    try:
        proc = subprocess.run(["git", *args], cwd=repo_root, input=stdin, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode not in (0, 1):                     # check-ignore exits 1 when nothing matched
        return None
    return [l for l in proc.stdout.split("\n") if l]


def is_git_repo(repo_root: Path) -> bool:
    out = _git_lines(repo_root, ["rev-parse", "--is-inside-work-tree"])
    return bool(out) and out[0] == "true"


def git_ignored(repo_root: Path, paths: list[str]) -> set[str]:
    if not paths or not is_git_repo(repo_root):
        return set()
    return set(_git_lines(repo_root, ["check-ignore", "--stdin"], "\n".join(paths) + "\n") or [])


def tracked_files(repo_root: Path) -> set[str] | None:
    out = _git_lines(repo_root, ["ls-files"])
    return set(out) if out is not None else None


def apply_scope(report: ScanReport, policy: dict[str, Any], repo_root: Path) -> tuple[ScanReport, dict[str, int]]:
    prefixes = tuple(policy.get("ignore_paths", []))
    files = sorted({f.file for f in report.findings if f.file})
    ignored_by_git = git_ignored(repo_root, files)
    kept, by_policy, by_git = [], 0, 0
    for f in report.findings:
        if f.file and any(f.file.startswith(p) for p in prefixes):
            by_policy += 1
        elif f.file and f.file in ignored_by_git:
            by_git += 1
        else:
            kept.append(f)
    excluded = {"policy_paths": by_policy, "git_ignored": by_git}
    if by_policy or by_git:
        report.findings = kept
        report.compute_summary()
    report.summary["excluded"] = excluded
    return report, excluded
