"""Build the explanatory pull-request description for agent-made fixes."""
from __future__ import annotations

from app.agent.models import Finding, FixProposal, Remediation, VerificationResult

FOOTER = ("\n---\n*Opened by the AI DevSecOps Agent. This change was generated automatically and **must be reviewed by a human** "
          "before merging. The agent cannot approve or merge its own pull requests.*\n")


def build_pr_body(run_id: str, proposals: list[FixProposal], findings: dict[str, Finding], remediations: dict[str, Remediation],
                  verification: VerificationResult, engine: str, escalations: list[dict[str, str]], notes: list[str] | None = None) -> str:
    badge = {"verified": "VERIFIED", "partial": "PARTIALLY VERIFIED", "failed": "FAILED", "skipped": "NOT VERIFIED"}[verification.status]
    lines = [f"## Automated security remediation (`{run_id}`)", "",
             f"**Verification:** {badge} - {verification.detail}", f"**Reasoning engine:** {engine}", ""]
    lines += ["### Changes", "", "| File | Strategy | Findings | What changed |", "|---|---|---|---|"]
    for p in proposals:
        lines.append(f"| `{p.file}` | {p.strategy} | {len(p.finding_ids)} | {p.description[:160].replace('|', '/')} |")
    lines += ["", "### Why these changes", ""]
    for p in proposals:
        for fid in p.finding_ids:
            f, r = findings.get(fid), remediations.get(fid)
            if not f:
                continue
            loc = f"{f.file}:{f.line_start}" if f.line_start else (f.file or "")
            lines.append(f"- **[{f.severity.value.upper()}] {f.title}** (`{loc}`, {f.tool})")
            if r:
                lines.append(f"  - Problem: {r.explanation}")
                lines.append(f"  - Risk: {r.risk}")
    if notes:
        lines += ["### Things to know", ""] + [f"- {n}" for n in notes] + [""]
    followups = [x for p in proposals for x in p.manual_followups]
    if followups:
        lines += ["", "### Required human follow-ups", ""] + [f"- [ ] {x}" for x in dict.fromkeys(followups)]
    if escalations:
        lines += ["", "### Not fixed automatically (needs a human)", ""] + [f"- `{e['finding_id']}`: {e['reason']}" for e in escalations[:15]]
    lines += ["", "### Verification detail", "",
              f"- Targeted findings: {verification.targeted}", f"- Resolved: {len(verification.resolved)}",
              f"- Still present: {len(verification.remaining)}", f"- Newly introduced in touched files: {len(verification.introduced)}"]
    if verification.tests.get("ran"):
        lines.append(f"- Test-suite: {'passed' if verification.tests.get('passed') else 'FAILED'}")
    lines += ["", "### Reviewer checklist", "",
              "- [ ] I read the diff and the explanation for every change",
              "- [ ] Behavioural changes (hashing, TLS, query parameters) are acceptable and tested",
              "- [ ] Credentials flagged above were rotated", FOOTER]
    return "\n".join(lines)
