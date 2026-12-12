"""Runtime security alerts and incident correlation (Phase 4).

Consumes the *existing* network-monitoring outputs (anomalies from ``AnalyticsEngine`` and per-application
samples from ``MetricsStorage``) and joins them with static/dynamic findings from the DevSecOps pipeline.

Outputs are hypotheses to investigate, never verdicts: the underlying measurements are sampled estimates.
"""
from __future__ import annotations

import hashlib
import statistics
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from app.agent.models import Finding, Severity

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
MIN_UPLOAD_BPS = 100 * 1024            # ignore spikes below 100 KB/s: too small to matter
# Weakness classes that make a given runtime symptom more plausible.
EXFIL_CWES = {"CWE-798", "CWE-200", "CWE-201", "CWE-918", "CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-22", "CWE-89", "CWE-319"}
DEGRADE_CWES = {"CWE-400", "CWE-770", "CWE-405", "CWE-674", "CWE-789"}


def _ts(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def _bump(severity: str) -> str:
    return SEV_ORDER[min(SEV_ORDER.index(severity) + 1, len(SEV_ORDER) - 1)]


def _alert(kind: str, severity: str, when: str | None, title: str, evidence: str, app: str | None = None, **extra: Any) -> dict[str, Any]:
    ident = hashlib.sha256(f"{kind}|{when}|{app}|{title}".encode()).hexdigest()[:8]
    return {"id": f"ALR-{ident}", "kind": kind, "severity": severity, "timestamp": when, "title": title,
            "evidence": evidence, "application": app, **extra}


def build_runtime_alerts(anomalies: list[dict[str, Any]], application_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for a in anomalies:
        metric = a.get("metric")
        if metric in {"latency_ms", "packet_loss_percent"}:
            alerts.append(_alert("connectivity_degradation", a.get("severity", "medium"), a.get("timestamp"),
                                 f"{a.get('label')} anomaly", a.get("evidence", ""), metric=metric, value=a.get("value")))
        elif metric == "upload_speed_mbps":
            alerts.append(_alert("upload_spike", a.get("severity", "medium"), a.get("timestamp"),
                                 "Host upload throughput spike", a.get("evidence", ""), metric=metric, value=a.get("value")))
        else:
            alerts.append(_alert("traffic_anomaly", "low", a.get("timestamp"), f"{a.get('label')} anomaly", a.get("evidence", ""),
                                 metric=metric, value=a.get("value")))

    by_app: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in application_rows:
        by_app[row.get("application") or "Other / Unattributed"].append(row)
    total_traffic = sum(float(r.get("download_bytes_per_second") or 0) + float(r.get("upload_bytes_per_second") or 0) for r in application_rows) or 1.0

    for app, rows in by_app.items():
        rows.sort(key=lambda r: r.get("timestamp") or "")
        up = [float(r.get("upload_bytes_per_second") or 0) for r in rows]
        down = [float(r.get("download_bytes_per_second") or 0) for r in rows]
        if len(up) >= 10 and statistics.pstdev(up) > 0:
            mean, sd = statistics.fmean(up), statistics.pstdev(up)
            spikes = [i for i, v in enumerate(up) if v >= MIN_UPLOAD_BPS and (v - mean) / sd >= 3.0]
            for i in spikes:
                alerts.append(_alert("upload_spike", "medium", rows[i].get("timestamp"), f"Upload spike from {app}",
                                     f"{up[i] / 1024:.0f} KB/s vs mean {mean / 1024:.0f} KB/s ({(up[i] - mean) / sd:.1f} sigma).", app=app, value=round(up[i], 1)))
        # Sustained, upload-dominated traffic: a classic (but not conclusive) exfiltration pattern.
        run = 0
        for i, (u, d) in enumerate(zip(up, down)):
            run = run + 1 if (u >= MIN_UPLOAD_BPS and u > 5 * max(d, 1.0)) else 0
            if run == 3:
                alerts.append(_alert("possible_exfiltration", "high", rows[i].get("timestamp"), f"Sustained upload-heavy traffic from {app}",
                                     "Three or more consecutive samples with upload more than 5x download. Could be a backup or sync; verify the destination.", app=app))
        share = sum(up) + sum(down)
        if app == "Other / Unattributed" and share / total_traffic > 0.4:
            alerts.append(_alert("unattributed_traffic", "medium", rows[-1].get("timestamp"), "Large share of traffic is unattributed",
                                 f"{share / total_traffic:.0%} of observed application traffic could not be mapped to an application.", app=app))
    alerts.sort(key=lambda a: a.get("timestamp") or "")
    return alerts


def correlate_incidents(alerts: list[dict[str, Any]], findings: list[Finding], window_minutes: int = 5) -> list[dict[str, Any]]:
    """Merge alerts that occur close together into incidents and link relevant security findings."""
    incidents: list[list[dict[str, Any]]] = []
    last: datetime | None = None
    for alert in alerts:
        when = _ts(alert.get("timestamp"))
        if incidents and when and last and when - last <= timedelta(minutes=window_minutes):
            incidents[-1].append(alert)
        else:
            incidents.append([alert])
        last = when or last

    results = []
    for group in incidents:
        kinds = {a["kind"] for a in group}
        severity = max((a["severity"] for a in group), key=SEV_ORDER.index)
        relevant_cwes = (EXFIL_CWES if kinds & {"possible_exfiltration", "upload_spike", "unattributed_traffic"} else set()) \
            | (DEGRADE_CWES if "connectivity_degradation" in kinds else set())
        related = []
        for f in findings:
            f_cwes = {c.split(":")[0].strip().upper() for c in f.cwe}
            if f.severity.rank >= Severity.MEDIUM.rank and (f_cwes & relevant_cwes or (f.category.value == "secret" and relevant_cwes & EXFIL_CWES)):
                related.append(f)
        related.sort(key=lambda f: -f.severity.rank)
        if any(f.severity.rank >= Severity.HIGH.rank for f in related) and "possible_exfiltration" in kinds:
            severity = _bump(severity)
        apps = sorted({a["application"] for a in group if a.get("application")})
        if "possible_exfiltration" in kinds:
            hypothesis = ("Upload-heavy traffic coincides with open weaknesses that could allow data exposure. This is a hypothesis: "
                          "confirm the destination and whether the transfer was expected before treating it as a breach.")
            actions = ["Identify the remote endpoints for the flagged application", "Review the linked findings and prioritise their remediation",
                       "Rotate any credentials flagged by secret detection"]
        elif "connectivity_degradation" in kinds:
            hypothesis = "Latency/packet-loss degradation observed. Likely network or host load; check linked availability findings if any."
            actions = ["Compare with host CPU/network load", "Re-run the network report for a longer window"]
        else:
            hypothesis = "Traffic anomaly observed without a strong security indicator."
            actions = ["Correlate with user activity and application launches"]
        confidence = "medium" if related and kinds & {"possible_exfiltration"} else "low"
        ident = hashlib.sha256("|".join(a["id"] for a in group).encode()).hexdigest()[:8]
        results.append({
            "id": f"INC-{ident}", "severity": severity, "start": group[0].get("timestamp"), "end": group[-1].get("timestamp"),
            "title": ("Possible data-exposure incident" if "possible_exfiltration" in kinds else
                      "Network degradation incident" if "connectivity_degradation" in kinds else "Network traffic anomaly"),
            "applications": apps, "alert_count": len(group), "alerts": group, "confidence": confidence,
            "related_findings": [{"id": f.id, "title": f.title, "severity": f.severity.value, "file": f.file, "tool": f.tool} for f in related[:8]],
            "hypothesis": hypothesis, "recommended_actions": actions})
    results.sort(key=lambda i: (-SEV_ORDER.index(i["severity"]), i["start"] or ""))
    return results
