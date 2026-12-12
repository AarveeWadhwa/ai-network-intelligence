"""Parsers that convert raw Semgrep / Gitleaks / Trivy / ZAP JSON into ``Finding``.

Design rules
------------
* Fingerprints never include line numbers, so a finding keeps its identity when
  unrelated edits shift the code. This is what makes post-fix verification reliable.
* Secret values are never stored, logged or forwarded to the LLM.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.agent.models import Category, Finding, Severity


def _digest(*parts: Any, length: int = 16) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:length]


def _norm_path(path: str | None, repo_root: Path | None) -> str | None:
    if not path:
        return None
    p = Path(path)
    if p.is_absolute() and repo_root:
        try:
            return p.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    return p.as_posix().removeprefix("./")


def _read_lines(repo_root: Path | None, rel: str | None, start: int | None, end: int | None) -> str | None:
    if not (repo_root and rel and start):
        return None
    try:
        text = (repo_root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    end = end or start
    return "\n".join(text[max(start - 1, 0):end])


def _squash(text: str | None) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


# --------------------------------------------------------------------- Semgrep
def parse_semgrep(data: dict[str, Any], repo_root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for item in data.get("results", []):
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        rel = _norm_path(item.get("path"), repo_root)
        start = (item.get("start") or {}).get("line")
        end = (item.get("end") or {}).get("line")
        snippet = extra.get("lines")
        if not snippet or "requires login" in str(snippet):
            snippet = _read_lines(repo_root, rel, start, end)
        rule_id = item.get("check_id", "semgrep.unknown")
        severity = Severity.parse(extra.get("severity"))
        # Semgrep ERROR maps to HIGH; promote when rule metadata says impact is high.
        if str(meta.get("impact", "")).upper() == "HIGH" and str(meta.get("likelihood", "")).upper() == "HIGH":
            severity = Severity.CRITICAL if severity == Severity.HIGH else severity
        fp = _digest("semgrep", rule_id, rel, _squash(snippet) or start)
        findings.append(Finding(
            id=f"SG-{fp[:8]}", fingerprint=fp, tool="semgrep", category=Category.SAST,
            rule_id=rule_id, title=rule_id.split(".")[-1].replace("-", " ").capitalize(),
            description=extra.get("message", ""), severity=severity,
            confidence=str(meta.get("confidence", "medium")).lower(),
            file=rel, line_start=start, line_end=end, snippet=(snippet or "")[:600] or None,
            cwe=_as_list(meta.get("cwe")), owasp=_as_list(meta.get("owasp")),
            references=_as_list(meta.get("references"))[:5],
            metadata={"likelihood": meta.get("likelihood"), "impact": meta.get("impact"),
                      "fix_regex": extra.get("fix_regex"), "fix": extra.get("fix")},
        ))
    return findings


# -------------------------------------------------------------------- Gitleaks
_CRITICAL_SECRET_HINTS = ("private-key", "aws", "gcp", "azure", "github-pat", "github-fine", "stripe",
                          "slack", "gitlab-pat", "openai", "anthropic", "gemini", "google")


def _mask_line(line: str, secret: str | None) -> str:
    if secret and secret != "REDACTED" and secret in line:
        return line.replace(secret, "***REDACTED***")
    return re.sub(r"""(["'])[^"']{6,}\1""", r"\1***REDACTED***\1", line)


def parse_gitleaks(data: list[dict[str, Any]] | None, repo_root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for item in data or []:
        rule = item.get("RuleID", "generic-secret")
        rel = _norm_path(item.get("File"), repo_root)
        start, end = item.get("StartLine"), item.get("EndLine")
        raw_line = _read_lines(repo_root, rel, start, end)
        snippet = _mask_line(_squash(raw_line), item.get("Secret")) if raw_line else None
        # Hash the (unstored) source line so identity survives line shifts; fall back
        # to Gitleaks' own fingerprint when the file is unavailable.
        identity = _squash(raw_line) if raw_line else item.get("Fingerprint", start)
        fp = _digest("gitleaks", rule, rel, identity)
        sev = Severity.CRITICAL if any(h in rule.lower() for h in _CRITICAL_SECRET_HINTS) else Severity.HIGH
        findings.append(Finding(
            id=f"GL-{fp[:8]}", fingerprint=fp, tool="gitleaks", category=Category.SECRET,
            rule_id=rule, title=item.get("Description") or "Hard-coded secret detected",
            description="A credential-like value was committed to the repository. Treat it as compromised: "
                        "rotate it, move it to a secret manager or environment variable, and purge it from history.",
            severity=sev, confidence="high" if float(item.get("Entropy") or 0) >= 3.5 else "medium",
            file=rel, line_start=start, line_end=end, snippet=snippet, cwe=["CWE-798"],
            owasp=["A07:2021 - Identification and Authentication Failures"],
            metadata={"commit": item.get("Commit") or None, "entropy": item.get("Entropy"),
                      "in_history_only": bool(item.get("Commit")) and not raw_line},
        ))
    return findings


# ----------------------------------------------------------------------- Trivy
def _max_cvss(cvss: dict[str, Any] | None) -> float | None:
    scores = [v.get("V3Score") for v in (cvss or {}).values() if isinstance(v, dict) and v.get("V3Score")]
    return float(max(scores)) if scores else None


def parse_trivy(data: dict[str, Any], repo_root: Path | None = None, container: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for result in data.get("Results", []) or []:
        target = result.get("Target")
        rel = None if container and result.get("Class") == "os-pkgs" else _norm_path(target, repo_root)
        category = Category.CONTAINER if container else Category.DEPENDENCY
        for v in result.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "UNKNOWN")
            fp = _digest("trivy", vid, v.get("PkgName"), v.get("InstalledVersion"), target)
            findings.append(Finding(
                id=f"TV-{fp[:8]}", fingerprint=fp, tool="trivy", category=category, rule_id=vid,
                title=v.get("Title") or f"{vid} in {v.get('PkgName')}",
                description=(v.get("Description") or "")[:800], severity=Severity.parse(v.get("Severity")),
                confidence="high", file=rel, cwe=_as_list(v.get("CweIDs")), cve=[vid] if vid.startswith("CVE") else [],
                cvss=_max_cvss(v.get("CVSS")), package=v.get("PkgName"),
                installed_version=v.get("InstalledVersion"), fixed_version=v.get("FixedVersion") or None,
                references=_as_list(v.get("References"))[:5],
                metadata={"target": target, "pkg_class": result.get("Class"), "status": v.get("Status")},
            ))
        for m in result.get("Misconfigurations") or []:
            cause = m.get("CauseMetadata") or {}
            fp = _digest("trivy-misconfig", m.get("ID"), target, _squash(m.get("Message")))
            findings.append(Finding(
                id=f"TM-{fp[:8]}", fingerprint=fp, tool="trivy", category=Category.IAC, rule_id=m.get("ID", "MISCONFIG"),
                title=m.get("Title") or "Misconfiguration", description=m.get("Message", ""),
                severity=Severity.parse(m.get("Severity")), confidence="high", file=rel,
                line_start=cause.get("StartLine"), line_end=cause.get("EndLine"),
                references=_as_list(m.get("References"))[:5], metadata={"resolution": m.get("Resolution")},
            ))
        for s in result.get("Secrets") or []:
            fp = _digest("trivy-secret", s.get("RuleID"), target, s.get("StartLine"))
            findings.append(Finding(
                id=f"TS-{fp[:8]}", fingerprint=fp, tool="trivy", category=Category.SECRET, rule_id=s.get("RuleID", "secret"),
                title=s.get("Title") or "Secret detected", description="Secret detected by Trivy (value redacted).",
                severity=Severity.parse(s.get("Severity")), confidence="high", file=rel,
                line_start=s.get("StartLine"), line_end=s.get("EndLine"), cwe=["CWE-798"],
            ))
    return findings


# ------------------------------------------------------------------------- ZAP
_ZAP_RISK = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}
_ZAP_CONF = {"4": "high", "3": "high", "2": "medium", "1": "low", "0": "low"}


def parse_zap(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            instances = alert.get("instances") or []
            paths = sorted({urlparse(i.get("uri", "")).path or "/" for i in instances})
            plugin = str(alert.get("pluginid", alert.get("alertRef", "zap")))
            fp = _digest("zap", plugin, site.get("@name"), ",".join(paths))
            cwe = alert.get("cweid")
            desc = re.sub(r"<[^>]+>", "", alert.get("desc", "") or "")
            findings.append(Finding(
                id=f"ZP-{fp[:8]}", fingerprint=fp, tool="zap", category=Category.DAST, rule_id=plugin,
                title=alert.get("name") or alert.get("alert", "ZAP alert"), description=desc[:800],
                severity=_ZAP_RISK.get(str(alert.get("riskcode")), Severity.LOW),
                confidence=_ZAP_CONF.get(str(alert.get("confidence")), "medium"),
                cwe=[f"CWE-{cwe}"] if cwe and str(cwe) not in {"0", "-1"} else [],
                references=_as_list(re.sub(r"<[^>]+>", " ", alert.get("reference", "") or "").split())[:5],
                metadata={"site": site.get("@name"), "paths": paths[:10], "instance_count": len(instances),
                          "solution": re.sub(r"<[^>]+>", "", alert.get("solution", "") or "")[:500],
                          "methods": sorted({i.get("method", "") for i in instances if i.get("method")})},
            ))
    return findings


# -------------------------------------------------------------- Sandbox behaviour
def parse_behavior(data: dict[str, Any], repo_root: Path | None = None) -> list[Finding]:
    """Findings from the program-behaviour sandbox report (see behavior/sandbox.py)."""
    findings: list[Finding] = []
    for program in data.get("programs", []) or []:
        rel = _norm_path(program.get("entry_path") or program.get("path"), repo_root)
        for bf in program.get("findings", []) or []:
            rule = f"behavior.{bf.get('rule', 'unknown')}"
            fp = _digest("sandbox", rule, rel)
            findings.append(Finding(
                id=f"BH-{fp[:8]}", fingerprint=fp, tool="sandbox", category=Category.BEHAVIOR, rule_id=rule,
                title=bf.get("title", "Unusual program behaviour"), description=bf.get("description", ""),
                severity=Severity.parse(bf.get("severity")), confidence="high", file=rel, snippet=(bf.get("evidence") or "")[:300] or None,
                cwe=["CWE-400"] if bf.get("rule") in {"cpu_sustained", "memory_exhaustion", "memory_growth", "process_explosion"} else [],
                metadata={"program": program.get("name"), "backend": program.get("backend"), "metrics": bf.get("metrics", {})}))
    return findings
