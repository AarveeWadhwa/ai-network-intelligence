import statistics
from collections import defaultdict
from datetime import datetime
from typing import Any

from app.services.anomaly_detector import AnomalyDetector


def _numeric_values(rows: list[dict], field: str) -> list[float]:
    return [float(row[field]) for row in rows if isinstance(row.get(field), (int, float))]


def _stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"average": None, "minimum": None, "maximum": None}
    return {
        "average": round(statistics.fmean(values), 4),
        "minimum": round(min(values), 4),
        "maximum": round(max(values), 4),
    }


class AnalyticsEngine:
    def __init__(self):
        self.anomaly_detector = AnomalyDetector()

    def analyze(self, system_samples: list[dict[str, Any]], application_samples: list[dict[str, Any]]) -> dict[str, Any]:
        samples = sorted(system_samples, key=lambda row: row.get("timestamp", ""))
        app_rows = application_samples

        download = _numeric_values(samples, "download_speed_mbps")
        upload = _numeric_values(samples, "upload_speed_mbps")
        latency = _numeric_values(samples, "latency_ms")
        packet_loss = _numeric_values(samples, "packet_loss_percent")

        app_totals: dict[str, dict[str, float]] = defaultdict(lambda: {"download_mb_estimated": 0.0, "upload_mb_estimated": 0.0, "sample_count": 0.0})
        app_confidence: dict[str, set[str]] = defaultdict(set)
        for row in app_rows:
            name = row.get("application") or "Other / Unattributed"
            interval = max(float(row.get("capture_interval_seconds") or 1.0), 0.0)
            # Application traffic is estimated by integrating sampled rates over
            # the database capture interval; it is not an OS-authoritative byte total.
            app_totals[name]["download_mb_estimated"] += max(float(row.get("download_bytes_per_second") or 0), 0) * interval / (1024 * 1024)
            app_totals[name]["upload_mb_estimated"] += max(float(row.get("upload_bytes_per_second") or 0), 0) * interval / (1024 * 1024)
            app_totals[name]["sample_count"] += 1
            app_confidence[name].add(str(row.get("classification_confidence") or "low"))

        applications = []
        for name, totals in app_totals.items():
            applications.append({
                "application": name,
                "estimated_download_mb": round(totals["download_mb_estimated"], 3),
                "estimated_upload_mb": round(totals["upload_mb_estimated"], 3),
                "sample_count": int(totals["sample_count"]),
                "classification_confidence": sorted(app_confidence[name]),
            })
        applications.sort(key=lambda item: item["estimated_download_mb"] + item["estimated_upload_mb"], reverse=True)

        anomalies = self.anomaly_detector.detect(samples)
        return {
            "sample_count": len(samples),
            "application_sample_count": len(app_rows),
            "period_start": samples[0].get("timestamp") if samples else None,
            "period_end": samples[-1].get("timestamp") if samples else None,
            "network": {
                "download_mbps": _stats(download),
                "upload_mbps": _stats(upload),
                "latency_ms": _stats(latency),
                "packet_loss_percent": _stats(packet_loss),
                # psutil packet counters are cumulative host counters; use the latest
                # observed value rather than summing repeated snapshots.
                "latest_packets_received_counter": int(samples[-1].get("packets_received") or 0) if samples else 0,
                "latest_packets_sent_counter": int(samples[-1].get("packets_sent") or 0) if samples else 0,
            },
            "applications": applications,
            "timeseries": [
                {
                    "timestamp": row.get("timestamp"),
                    "download_speed_mbps": row.get("download_speed_mbps"),
                    "upload_speed_mbps": row.get("upload_speed_mbps"),
                    "latency_ms": row.get("latency_ms"),
                    "packet_loss_percent": row.get("packet_loss_percent"),
                }
                for row in samples
            ],
            "anomalies": anomalies,
        }
