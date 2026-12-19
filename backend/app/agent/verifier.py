"""Verify remediation by re-running the scanners on the patched code (Phase 3).

Identity is by fingerprint (not line number), so a finding counts as resolved only when it no
longer appears anywhere after the fix. Findings that *appear* in touched files after the fix are
reported as regressions. If a scanner that worked before cannot run now, verification is
``skipped`` rather than optimistically passing.
"""
from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path
from typing import Callable

from app.agent.models import ScanReport, VerificationResult

CODE_SCANNERS = {"semgrep", "gitleaks", "trivy"}


def run_tests(worktree: Path, command: str | None = None, timeout: int = 600) -> dict:
    cmd = shlex.split(command) if command else [sys.executable, "-m", "pytest", "backend", "-q", "-x", "--asyncio-mode=auto"]
    try:
        proc = subprocess.run(cmd, cwd=worktree, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"ran": False, "passed": False, "detail": type(error).__name__}
    tail = (proc.stdout or proc.stderr).strip().splitlines()[-3:]
    return {"ran": True, "passed": proc.returncode == 0, "returncode": proc.returncode, "detail": " | ".join(tail)[:300]}


class Verifier:
    def __init__(self, rescan: Callable[[Path], ScanReport]):
        self.rescan = rescan

    def verify(self, before: ScanReport, targeted: set[str], touched_files: set[str], worktree: Path,
               test_command: str | None = None, with_tests: bool = False) -> VerificationResult:
        after = self.rescan(worktree)
        # GitHub imports may include a `sandbox` behavior report, which measures
        # submitted program execution rather than source-code findings. It cannot
        # be rerun against a source safe-copy and must not block code-fix checks.
        before_ok = {t.tool for t in before.tools if t.status == "ok" and t.tool in CODE_SCANNERS}
        after_status = {t.tool: t.status for t in after.tools}
        lost = sorted(t for t in before_ok if after_status.get(t) != "ok")
        if lost:
            return VerificationResult(status="skipped", targeted=len(targeted),
                                      detail=f"Cannot verify: scanner(s) {', '.join(lost)} did not run after the fix.")

        before_fp = {f.fingerprint for f in before.findings}
        after_fp = {f.fingerprint for f in after.findings}
        resolved = sorted(targeted - after_fp)
        remaining = sorted(targeted & after_fp)
        introduced = sorted(f.fingerprint for f in after.findings if f.fingerprint not in before_fp and (f.file in touched_files))

        tests = run_tests(worktree, test_command) if with_tests else {"ran": False}
        tests_failed = bool(tests.get("ran")) and not tests.get("passed")
        rate = round(len(resolved) / len(targeted), 3) if targeted else None

        if introduced or tests_failed or not resolved:
            status = "failed"
        elif remaining:
            status = "partial"
        else:
            status = "verified"
        detail = f"{len(resolved)}/{len(targeted)} targeted finding(s) resolved; {len(introduced)} new finding(s) introduced in touched files"
        if tests_failed:
            detail += "; test-suite FAILED"
        return VerificationResult(status=status, resolved=resolved, remaining=remaining, introduced=introduced,
                                  targeted=len(targeted), remediation_success_rate=rate, tests=tests, detail=detail)
