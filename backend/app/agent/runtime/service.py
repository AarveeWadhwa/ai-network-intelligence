"""Glue between the existing monitoring database and the incident correlator (read-only)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.agent.models import Finding
from app.agent.runtime.correlator import build_runtime_alerts, correlate_incidents


def runtime_incidents(db_path: Path | None, findings: list[Finding], period_minutes: int = 60) -> dict[str, Any]:
    # Imported lazily so the agent service still starts when monitoring dependencies are absent.
    from app.services.analytics_engine import AnalyticsEngine
    from app.services.metrics_storage import MetricsStorage

    default_db = Path(__file__).resolve().parents[3] / "data" / "network_intelligence.db"
    if not Path(db_path or default_db).exists():          # read-only: never create an empty monitoring database
        return {"available": False, "reason": "no monitoring database found; start the network-monitoring backend first",
                "alerts": [], "incidents": []}
    storage = MetricsStorage(db_path) if db_path else MetricsStorage()
    end = datetime.now(timezone.utc)
    system, apps = storage.get_samples((end - timedelta(minutes=period_minutes)).isoformat(), end.isoformat())
    if not system:
        return {"available": False, "reason": "no stored samples in this period", "alerts": [], "incidents": []}
    analytics = AnalyticsEngine().analyze(system, apps)
    alerts = build_runtime_alerts(analytics["anomalies"], apps)
    return {"available": True, "period_minutes": period_minutes, "sample_count": analytics["sample_count"],
            "alerts": alerts, "incidents": correlate_incidents(alerts, findings)}
