"""Correlate duplicate or related findings so humans and the LLM see root causes, not noise."""
from __future__ import annotations

import hashlib
from collections import defaultdict

from app.agent.models import Finding, FindingGroup, Severity


def _gid(*parts: str) -> str:
    return "GRP-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:8]


def _max_sev(findings: list[Finding]) -> Severity:
    return max((f.severity for f in findings), key=lambda s: s.rank)


def _version_key(v: str | None) -> tuple:
    parts = []
    for chunk in (v or "0").replace("-", ".").split("."):
        parts.append((0, int(chunk)) if chunk.isdigit() else (-1, 0))
    return tuple(parts)


def correlate(findings: list[Finding]) -> list[FindingGroup]:
    groups: list[FindingGroup] = []
    by_id = {f.id: f for f in findings}

    # 1. Same package, several CVEs -> one upgrade resolves them all.
    by_pkg: dict[tuple, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.package:
            by_pkg[(f.package, f.installed_version, f.file)].append(f)
    for (pkg, ver, file), items in by_pkg.items():
        if len(items) > 1:
            fixes = [i.fixed_version for i in items if i.fixed_version]
            target = max(fixes, key=_version_key) if fixes else None
            groups.append(FindingGroup(
                group_id=_gid("pkg", pkg, str(ver), str(file)), kind="same_package",
                title=f"{len(items)} vulnerabilities in {pkg} {ver}", finding_ids=[i.id for i in items],
                severity=_max_sev(items),
                rationale=f"All findings come from one dependency; upgrading {pkg} to {target or 'a patched release'} addresses them together."))

    # 2. Same CVE reported for several targets (e.g. filesystem + container image).
    by_cve: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        for cve in f.cve:
            by_cve[cve].append(f)
    for cve, items in by_cve.items():
        if len({i.metadata.get("target") or i.file for i in items}) > 1:
            groups.append(FindingGroup(
                group_id=_gid("cve", cve), kind="same_cve", title=f"{cve} reported in multiple targets",
                finding_ids=[i.id for i in items], severity=_max_sev(items),
                rationale="The same advisory appears in several scan targets; fix once at the source dependency."))

    # 3. Different tools flagging the same place (same file, nearby lines).
    located = [f for f in findings if f.file and f.line_start]
    located.sort(key=lambda f: (f.file, f.line_start))
    cluster: list[Finding] = []
    def flush():
        if len({f.tool for f in cluster}) > 1 or len({f.rule_id for f in cluster}) > 1:
            if len(cluster) > 1:
                groups.append(FindingGroup(
                    group_id=_gid("loc", cluster[0].file, str(cluster[0].line_start)), kind="same_location",
                    title=f"{len(cluster)} findings around {cluster[0].file}:{cluster[0].line_start}",
                    finding_ids=[f.id for f in cluster], severity=_max_sev(cluster),
                    rationale="Multiple rules/tools point at the same code region; they likely share one root cause."))
    for f in located:
        if cluster and (f.file != cluster[-1].file or f.line_start - (cluster[-1].line_end or cluster[-1].line_start) > 3):
            flush()
            cluster = []
        cluster.append(f)
    flush()

    # 4. Same rule repeated across files -> systemic coding pattern.
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.category.value in {"sast", "iac"}:
            by_rule[f.rule_id].append(f)
    for rule, items in by_rule.items():
        if len(items) >= 3 and len({i.file for i in items}) > 1:
            groups.append(FindingGroup(
                group_id=_gid("rule", rule), kind="same_rule", title=f"Pattern '{rule.split('.')[-1]}' repeated {len(items)} times",
                finding_ids=[i.id for i in items], severity=_max_sev(items),
                rationale="A repeated pattern indicates a systemic habit; fix with a shared helper or a lint rule."))

    groups.sort(key=lambda g: -g.severity.rank)
    for g in groups:                       # sanity: drop ids that no longer exist
        g.finding_ids = [i for i in g.finding_ids if i in by_id]
    return groups
