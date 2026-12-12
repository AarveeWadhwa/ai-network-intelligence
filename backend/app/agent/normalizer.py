"""Convert raw scanner outputs into the common ``ScanReport`` JSON format (Phase 1)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from app.agent.models import Finding, ScanReport, Severity, ToolRun
from app.agent.scanners import parsers, runner

# file-name stem -> (tool name, parser callable)
RAW_FILES = {
    "semgrep": ("semgrep-results.json", "semgrep"),
    "gitleaks": ("gitleaks-results.json", "gitleaks"),
    "trivy": ("trivy-fs-results.json", "trivy"),
    "trivy-image": ("trivy-image-results.json", "trivy-image"),
    "zap": ("zap-report.json", "zap"),
    "behavior": ("behavior-report.json", "sandbox"),
}


def _load_json(path: Path) -> Any:
    text = path.read_text(encoding="utf-8").strip()
    return json.loads(text) if text else None


def git_commit(repo_root: Path) -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, capture_output=True, text=True, timeout=10, check=False)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def normalize_directory(raw_dir: Path, repo_root: Path | None = None, extra_runs: list[ToolRun] | None = None) -> ScanReport:
    """Read whichever raw scanner files exist in ``raw_dir`` and build one report."""
    findings: list[Finding] = []
    runs: dict[str, ToolRun] = {r.tool: r for r in (extra_runs or [])}

    for key, (filename, tool) in RAW_FILES.items():
        path = raw_dir / filename
        if not path.exists():
            runs.setdefault(tool, ToolRun(tool=tool, status="not_run", detail="no result file found"))
            continue
        try:
            data = _load_json(path)
            if tool == "semgrep":
                parsed = parsers.parse_semgrep(data or {}, repo_root)
            elif tool == "gitleaks":
                parsed = parsers.parse_gitleaks(data, repo_root)
            elif tool == "trivy":
                parsed = parsers.parse_trivy(data or {}, repo_root)
            elif tool == "trivy-image":
                parsed = parsers.parse_trivy(data or {}, repo_root, container=True)
            elif tool == "sandbox":
                parsed = parsers.parse_behavior(data or {}, repo_root)
            else:
                parsed = parsers.parse_zap(data or {})
        except (json.JSONDecodeError, OSError, AttributeError, TypeError) as error:
            runs[tool] = ToolRun(tool=tool, status="error", detail=f"could not parse {filename}: {type(error).__name__}")
            continue
        prior = runs.get(tool)
        runs[tool] = ToolRun(tool=tool, status="ok", version=prior.version if prior else None, finding_count=len(parsed))
        findings.extend(parsed)

    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.fingerprint, f)
    ordered = sorted(unique.values(), key=lambda f: (-f.severity.rank, f.tool, f.file or "", f.line_start or 0))

    report = ScanReport(commit=git_commit(repo_root) if repo_root else None,
                        target=str(repo_root) if repo_root else None,
                        tools=list(runs.values()), findings=ordered)
    report.compute_summary()
    return report


def run_all_scanners(repo_root: Path, out_dir: Path, rules_dir: Path | None, registry: list[str] | None = None,
                     targets: list[str] | None = None, include_trivy: bool = True) -> ScanReport:
    """Execute every installed scanner against ``repo_root`` and normalise the output."""
    out_dir.mkdir(parents=True, exist_ok=True)
    runs = [runner.run_semgrep(repo_root, out_dir, rules_dir, targets, registry)[0],
            runner.run_gitleaks(repo_root, out_dir)[0]]
    if include_trivy:
        runs.append(runner.run_trivy_fs(repo_root, out_dir)[0])
    return normalize_directory(out_dir, repo_root, runs)


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts
