"""Security gate: decide whether a scan result is acceptable (Phase 1).

The policy lives in ``security-policy.json`` so thresholds are reviewed like code.
Findings in ``ignore_paths`` stay visible in reports but do not break the gate, and
every accepted risk must name a reason and an expiry date so exceptions cannot rot.
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from app.agent.models import Finding, ScanReport, Severity

DEFAULT_POLICY: dict[str, Any] = {
    "max_findings": {"critical": 0, "high": 5, "medium": None, "low": None},
    "fail_on_categories": ["secret"],
    "min_severity_for_category_gate": "medium",
    "required_tools": ["semgrep", "gitleaks", "trivy"],
    "ignore_paths": [],
    "accepted_risks": [],
}


def load_policy(path: Path | None) -> dict[str, Any]:
    policy = json.loads(json.dumps(DEFAULT_POLICY))
    if path and Path(path).exists():
        policy.update(json.loads(Path(path).read_text(encoding="utf-8")))
    return policy


def _accepted(policy: dict[str, Any], finding: Finding, today: date) -> bool:
    for risk in policy.get("accepted_risks", []):
        if risk.get("fingerprint") != finding.fingerprint:
            continue
        expires = risk.get("expires")
        if not risk.get("reason") or not expires:
            continue  # an exception without a reason and expiry is not honoured
        try:
            if date.fromisoformat(expires) >= today:
                return True
        except ValueError:
            continue
    return False


def evaluate_policy(report: ScanReport, policy: dict[str, Any], strict_tools: bool = True,
                    today: date | None = None) -> dict[str, Any]:
    today = today or date.today()
    ignore = tuple(policy.get("ignore_paths", []))
    gated: list[Finding] = []
    ignored = accepted = 0
    for f in report.findings:
        if f.file and any(f.file.startswith(p) for p in ignore):
            ignored += 1
        elif _accepted(policy, f, today):
            accepted += 1
        else:
            gated.append(f)

    counts = {s.value: 0 for s in Severity}
    for f in gated:
        counts[f.severity.value] += 1

    violations: list[dict[str, Any]] = []
    for sev, limit in policy.get("max_findings", {}).items():
        if limit is not None and counts.get(sev, 0) > limit:
            violations.append({"rule": f"max_{sev}", "message": f"{counts[sev]} {sev} finding(s) exceed the allowed maximum of {limit}."})

    floor = Severity.parse(policy.get("min_severity_for_category_gate", "medium")).rank
    for category in policy.get("fail_on_categories", []):
        hits = [f for f in gated if f.category.value == category and f.severity.rank >= floor]
        if hits:
            violations.append({"rule": f"category_{category}", "message": f"{len(hits)} {category} finding(s) are not allowed in this repository."})

    missing: list[str] = []
    if strict_tools:
        status = {t.tool: t.status for t in report.tools}
        missing = [t for t in policy.get("required_tools", []) if status.get(t) != "ok"]
        for tool in missing:
            violations.append({"rule": "required_tool", "message": f"Required scanner '{tool}' did not produce a valid result ({status.get(tool, 'not_run')})."})

    return {"passed": not violations, "violations": violations, "gated_counts": counts,
            "ignored_by_path": ignored, "accepted_risks": accepted, "missing_tools": missing,
            "evaluated_at": today.isoformat()}
