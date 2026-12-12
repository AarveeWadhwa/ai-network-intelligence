"""Risk-based prioritisation using severity, exploitability and code context.

The scoring is deliberately transparent: each point added or removed is recorded as a
human-readable factor so reviewers can challenge the ranking.
"""
from __future__ import annotations

from app.agent.models import Finding, PriorityScore, Severity

BASE = {Severity.CRITICAL: 85, Severity.HIGH: 65, Severity.MEDIUM: 40, Severity.LOW: 15, Severity.INFO: 3}
# CWE classes with a practical, commonly weaponised exploit path.
HIGH_EXPLOITABILITY_CWE = {"CWE-89", "CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-798", "CWE-918", "CWE-22", "CWE-77"}
EXPOSED_PATH_HINTS = ("routes", "api/", "main.py", "app.py", "views", "handlers", "server")
LOW_VALUE_PATH_HINTS = ("test", "tests/", "evaluation/", "examples/", "docs/", "fixtures")


def _cwe_ids(f: Finding) -> set[str]:
    out = set()
    for c in f.cwe:
        token = c.split(":")[0].strip().upper()
        if token.startswith("CWE-"):
            out.add(token)
    return out


def score_finding(f: Finding) -> PriorityScore:
    score = float(BASE[f.severity])
    factors = [f"Base score {BASE[f.severity]} from {f.severity.value} severity"]

    if f.cvss:
        adj = round((f.cvss - 5.0) * 2)
        score += adj
        factors.append(f"CVSS {f.cvss} adjusts score by {adj:+d}")
    if f.category.value == "secret":
        score += 10
        factors.append("+10 live-credential risk: secrets are directly usable by an attacker")
    if _cwe_ids(f) & HIGH_EXPLOITABILITY_CWE:
        score += 8
        factors.append(f"+8 exploitability: {', '.join(sorted(_cwe_ids(f) & HIGH_EXPLOITABILITY_CWE))} has well-known exploit techniques")
    if f.category.value == "dast":
        score += 6
        factors.append("+6 confirmed against the running application (dynamic evidence)")
    if f.file and any(h in f.file.lower() for h in EXPOSED_PATH_HINTS) and f.category.value in {"sast", "dast"}:
        score += 6
        factors.append("+6 context: code sits on a network-facing path")
    if f.file and any(h in f.file.lower() for h in LOW_VALUE_PATH_HINTS):
        score -= 25
        factors.append("-25 context: test, example or documentation path")
    if f.confidence == "low":
        score -= 10
        factors.append("-10 low detection confidence")
    elif f.confidence == "high":
        score += 3
        factors.append("+3 high detection confidence")
    if f.fixed_version:
        factors.append(f"Fix available: upgrade to {f.fixed_version} (quick win)")

    score = max(0.0, min(100.0, score))
    priority = "P0" if score >= 85 else "P1" if score >= 65 else "P2" if score >= 40 else "P3"
    return PriorityScore(finding_id=f.id, score=round(score, 1), priority=priority, factors=factors)


def prioritize(findings: list[Finding]) -> list[PriorityScore]:
    return sorted((score_finding(f) for f in findings), key=lambda p: -p.score)
