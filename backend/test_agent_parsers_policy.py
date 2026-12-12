from datetime import date
from pathlib import Path

from app.agent.correlation import correlate
from app.agent.models import Category, Finding, ScanReport, Severity
from app.agent.prioritizer import score_finding
from app.agent.scanners.parsers import parse_gitleaks, parse_semgrep, parse_trivy, parse_zap
from app.agent.thresholds import evaluate_policy, load_policy

SEMGREP = {"results": [{"check_id": "ainip.python.yaml-unsafe-load", "path": "app.py", "start": {"line": 3}, "end": {"line": 3},
                        "extra": {"message": "bad", "severity": "ERROR", "lines": "requires login",
                                  "metadata": {"cwe": ["CWE-502: x"], "confidence": "HIGH"}}}]}


def _repo(tmp_path: Path, body: str) -> Path:
    (tmp_path / "app.py").write_text(body)
    return tmp_path


def test_semgrep_fingerprint_survives_line_shift(tmp_path):
    root = _repo(tmp_path, "import yaml\n\nyaml.load(x)\n")
    first = parse_semgrep(SEMGREP, root)[0]
    (root / "app.py").write_text("# new comment\n# another\nimport yaml\n\nyaml.load(x)\n")
    shifted = {"results": [{**SEMGREP["results"][0], "start": {"line": 5}, "end": {"line": 5}}]}
    assert parse_semgrep(shifted, root)[0].fingerprint == first.fingerprint
    assert first.severity == Severity.HIGH and first.category == Category.SAST


def test_gitleaks_never_stores_secret_value(tmp_path):
    secret = "AK" + "IA" + "ABCDEFGHIJKLMNOP"      # built at runtime so this file itself never looks like a leaked key
    root = _repo(tmp_path, f'KEY = "{secret}"\n')
    raw = [{"RuleID": "aws-access-token", "File": "app.py", "StartLine": 1, "EndLine": 1, "Secret": secret, "Match": secret,
            "Entropy": 3.9, "Fingerprint": "x"}]
    finding = parse_gitleaks(raw, root)[0]
    assert secret not in finding.model_dump_json()
    assert finding.severity == Severity.CRITICAL and "CWE-798" in finding.cwe


def test_trivy_vulnerability_and_container_flag():
    data = {"Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2020-1", "PkgName": "pyyaml", "InstalledVersion": "5.3", "FixedVersion": "5.4", "Severity": "CRITICAL",
         "CVSS": {"nvd": {"V3Score": 9.8}}}]}]}
    f = parse_trivy(data)[0]
    assert (f.package, f.fixed_version, f.cvss, f.category) == ("pyyaml", "5.4", 9.8, Category.DEPENDENCY)
    assert parse_trivy(data, container=True)[0].category == Category.CONTAINER


def test_zap_alert_parsing():
    data = {"site": [{"@name": "http://x", "alerts": [{"pluginid": "10038", "name": "CSP missing", "riskcode": "2", "confidence": "3",
                                                         "cweid": "693", "instances": [{"uri": "http://x/a?q=1", "method": "GET"}]}]}]}
    f = parse_zap(data)[0]
    assert f.severity == Severity.MEDIUM and f.cwe == ["CWE-693"] and f.metadata["paths"] == ["/a"]


def _finding(i, sev, cat=Category.SAST, **kw):
    return Finding(id=i, fingerprint=i * 4, tool="t", category=cat, rule_id=kw.pop("rule_id", "r"), title="t", severity=sev, **kw)


def test_policy_thresholds_ignore_paths_and_expiring_exceptions():
    findings = [_finding("a", Severity.CRITICAL, file="x.py"), _finding("b", Severity.CRITICAL, file="evaluation/vulnerable_samples/y.py")]
    report = ScanReport(findings=findings, tools=[])
    policy = {"max_findings": {"critical": 0}, "ignore_paths": ["evaluation/vulnerable_samples/"], "required_tools": [], "accepted_risks": []}
    assert not evaluate_policy(report, policy, strict_tools=False)["passed"]
    policy["accepted_risks"] = [{"fingerprint": "aaaa", "reason": "tracked in JIRA-1", "expires": "2999-01-01"}]
    assert evaluate_policy(report, policy, strict_tools=False)["passed"]
    policy["accepted_risks"][0]["expires"] = "2000-01-01"          # expired exceptions are not honoured
    assert not evaluate_policy(report, policy, strict_tools=False, today=date(2026, 12, 6))["passed"]


def test_policy_fails_when_required_scanner_missing_and_default_policy_loads():
    report = ScanReport(findings=[], tools=[])
    result = evaluate_policy(report, load_policy(None), strict_tools=True)
    assert not result["passed"] and "semgrep" in result["missing_tools"]


def test_secret_category_gate():
    report = ScanReport(findings=[_finding("s", Severity.HIGH, cat=Category.SECRET, file="a.py")], tools=[])
    policy = {"max_findings": {}, "fail_on_categories": ["secret"], "required_tools": []}
    assert not evaluate_policy(report, policy, strict_tools=False)["passed"]


def test_correlation_groups_package_cves():
    fs = [_finding("a", Severity.HIGH, Category.DEPENDENCY, package="requests", installed_version="2.19", fixed_version="2.20", file="r.txt"),
          _finding("b", Severity.CRITICAL, Category.DEPENDENCY, package="requests", installed_version="2.19", fixed_version="2.31", file="r.txt")]
    groups = correlate(fs)
    assert groups[0].kind == "same_package" and groups[0].severity == Severity.CRITICAL and "2.31" in groups[0].rationale


def test_prioritizer_context_and_exploitability():
    prod = score_finding(_finding("a", Severity.HIGH, file="backend/app/api/routes.py", cwe=["CWE-89: x"], confidence="high"))
    test = score_finding(_finding("b", Severity.HIGH, file="tests/test_x.py", cwe=["CWE-89: x"], confidence="high"))
    assert prod.score > test.score and prod.priority in {"P0", "P1"} and any("network-facing" in f for f in prod.factors)
