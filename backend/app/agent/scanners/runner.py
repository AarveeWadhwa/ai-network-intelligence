"""Thin, safe wrappers that execute the real scanners.

* Arguments are always passed as a list (never through a shell).
* A missing binary is reported as ``unavailable`` - it is never silently treated as "clean".
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from app.agent.models import ToolRun


def _version(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80] if (out.stdout or out.stderr) else None
    except (OSError, subprocess.SubprocessError):
        return None


def _run(cmd: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)


def run_semgrep(repo_root: Path, out_dir: Path, rules_dir: Path | None, targets: list[str] | None = None,
                registry: list[str] | None = None, timeout: int = 600) -> tuple[ToolRun, Path | None]:
    exe = shutil.which("semgrep")
    if not exe:
        return ToolRun(tool="semgrep", status="unavailable", detail="semgrep not installed"), None
    out = out_dir / "semgrep-results.json"
    cmd = [exe, "scan", "--json", "--output", str(out), "--metrics=off", "--disable-version-check", "--quiet"]
    for cfg in ([str(rules_dir)] if rules_dir else []) + (registry or []):
        cmd += ["--config", cfg]
    cmd += targets or ["."]
    try:
        proc = _run(cmd, repo_root, timeout)
    except subprocess.TimeoutExpired:
        return ToolRun(tool="semgrep", status="error", detail=f"timed out after {timeout}s"), None
    if not out.exists():
        return ToolRun(tool="semgrep", status="error", detail=(proc.stderr or "no output")[-300:]), None
    return ToolRun(tool="semgrep", status="ok", version=_version([exe, "--version"])), out


def run_gitleaks(repo_root: Path, out_dir: Path, scan_history: bool = False, timeout: int = 600) -> tuple[ToolRun, Path | None]:
    exe = shutil.which("gitleaks")
    if not exe:
        return ToolRun(tool="gitleaks", status="unavailable", detail="gitleaks not installed"), None
    out = out_dir / "gitleaks-results.json"
    cmd = [exe, "detect", "--source", str(repo_root), "--report-format", "json", "--report-path", str(out),
           "--redact", "--no-banner", "--exit-code", "0", "--log-level", "error"]
    if not scan_history:
        cmd.append("--no-git")
    try:
        proc = _run(cmd, repo_root, timeout)
    except subprocess.TimeoutExpired:
        return ToolRun(tool="gitleaks", status="error", detail=f"timed out after {timeout}s"), None
    if not out.exists():
        return ToolRun(tool="gitleaks", status="error", detail=(proc.stderr or "no output")[-300:]), None
    return ToolRun(tool="gitleaks", status="ok", version=_version([exe, "version"])), out


def run_trivy_fs(repo_root: Path, out_dir: Path, timeout: int = 900) -> tuple[ToolRun, Path | None]:
    exe = shutil.which("trivy")
    if not exe:
        return ToolRun(tool="trivy", status="unavailable", detail="trivy not installed"), None
    out = out_dir / "trivy-fs-results.json"
    cmd = [exe, "fs", "--format", "json", "--output", str(out), "--scanners", "vuln,misconfig,secret",
           "--exit-code", "0", "--quiet", "--skip-dirs", ".venv,node_modules,.git", str(repo_root)]
    try:
        proc = _run(cmd, repo_root, timeout)
    except subprocess.TimeoutExpired:
        return ToolRun(tool="trivy", status="error", detail=f"timed out after {timeout}s"), None
    if not out.exists():
        return ToolRun(tool="trivy", status="error", detail=(proc.stderr or "no output")[-300:]), None
    return ToolRun(tool="trivy", status="ok", version=_version([exe, "--version"])), out


def run_trivy_image(image: str, out_dir: Path, timeout: int = 900) -> tuple[ToolRun, Path | None]:
    exe = shutil.which("trivy")
    if not exe:
        return ToolRun(tool="trivy-image", status="unavailable", detail="trivy not installed"), None
    out = out_dir / "trivy-image-results.json"
    cmd = [exe, "image", "--format", "json", "--output", str(out), "--exit-code", "0", "--quiet", image]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return ToolRun(tool="trivy-image", status="error", detail=f"timed out after {timeout}s"), None
    if not out.exists():
        return ToolRun(tool="trivy-image", status="error", detail=(proc.stderr or "no output")[-300:]), None
    return ToolRun(tool="trivy-image", status="ok", version=_version([exe, "--version"])), out
