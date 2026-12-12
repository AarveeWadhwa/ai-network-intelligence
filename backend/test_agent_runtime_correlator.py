from app.agent.models import Category, Finding, Severity
from app.agent.runtime.correlator import build_runtime_alerts, correlate_incidents


def _rows(n=30, spike_from=20):
    rows = []
    for i in range(n):
        up = 400_000.0 if i >= spike_from else 2_000.0
        rows.append({"timestamp": f"2026-12-06T10:{i:02d}:00+00:00", "application": "Python", "upload_bytes_per_second": up,
                     "download_bytes_per_second": 1_000.0})
    return rows


def test_sustained_upload_raises_exfiltration_hypothesis_and_links_findings():
    alerts = build_runtime_alerts([], _rows())
    kinds = {a["kind"] for a in alerts}
    assert "possible_exfiltration" in kinds
    secret = Finding(id="S1", fingerprint="s", tool="gitleaks", category=Category.SECRET, rule_id="aws", title="key", severity=Severity.CRITICAL,
                     cwe=["CWE-798"], file="a.py")
    incidents = correlate_incidents(alerts, [secret])
    top = incidents[0]
    assert top["severity"] == "critical" and top["related_findings"][0]["id"] == "S1"
    assert "hypothesis" in top["hypothesis"].lower() and top["confidence"] == "medium"


def test_quiet_traffic_has_no_incidents():
    assert correlate_incidents(build_runtime_alerts([], _rows(spike_from=999)), []) == []


def test_latency_anomaly_becomes_degradation_incident_without_security_links():
    anomaly = {"timestamp": "2026-12-06T10:00:00+00:00", "metric": "latency_ms", "label": "Network latency", "value": 900, "severity": "high", "evidence": "x"}
    inc = correlate_incidents(build_runtime_alerts([anomaly], []), [])[0]
    assert inc["title"] == "Network degradation incident" and inc["related_findings"] == []
