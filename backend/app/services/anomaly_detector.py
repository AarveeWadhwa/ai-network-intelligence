import statistics
from typing import Any


class AnomalyDetector:
    """Conservative statistical anomaly detection over stored network samples."""

    MIN_BASELINE_SAMPLES = 10
    Z_SCORE_THRESHOLD = 3.0

    def detect(self, samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
        anomalies: list[dict[str, Any]] = []
        metrics = {
            "download_speed_mbps": "Download throughput",
            "upload_speed_mbps": "Upload throughput",
            "latency_ms": "Network latency",
        }

        for field, label in metrics.items():
            valid = [row for row in samples if isinstance(row.get(field), (int, float))]
            if len(valid) < self.MIN_BASELINE_SAMPLES:
                continue
            values = [float(row[field]) for row in valid]
            mean = statistics.fmean(values)
            stddev = statistics.pstdev(values)
            if stddev <= 1e-9:
                continue
            for row in valid:
                value = float(row[field])
                z_score = (value - mean) / stddev
                if abs(z_score) >= self.Z_SCORE_THRESHOLD:
                    anomalies.append({
                        "timestamp": row.get("timestamp"),
                        "metric": field,
                        "label": label,
                        "value": round(value, 4),
                        "baseline_mean": round(mean, 4),
                        "z_score": round(z_score, 2),
                        "severity": "high" if abs(z_score) >= 5 else "medium",
                        "evidence": f"Observed value was {abs(z_score):.1f} standard deviations from the period mean.",
                    })

        # Packet loss is also flagged using a transparent operational threshold.
        for row in samples:
            loss = row.get("packet_loss_percent")
            if isinstance(loss, (int, float)) and loss >= 1.0:
                anomalies.append({
                    "timestamp": row.get("timestamp"),
                    "metric": "packet_loss_percent",
                    "label": "Packet loss",
                    "value": round(float(loss), 3),
                    "baseline_mean": None,
                    "z_score": None,
                    "severity": "high" if loss >= 5.0 else "medium",
                    "evidence": "Packet loss reached or exceeded the configured 1% investigation threshold.",
                })

        anomalies.sort(key=lambda item: item.get("timestamp") or "")
        return anomalies
