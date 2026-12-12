import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any


class MetricsStorage:
    """Persists sampled system and application metrics in SQLite."""

    def __init__(self, db_path: str | Path | None = None):
        default_path = Path(__file__).resolve().parents[2] / "data" / "network_intelligence.db"
        self.db_path = Path(db_path) if db_path else default_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self._connection() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS network_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    capture_interval_seconds REAL NOT NULL DEFAULT 5,
                    sampling_interval_seconds REAL,
                    download_speed_mbps REAL,
                    upload_speed_mbps REAL,
                    total_downloaded_bytes INTEGER,
                    total_uploaded_bytes INTEGER,
                    packets_received INTEGER,
                    packets_sent INTEGER,
                    incoming_errors INTEGER,
                    outgoing_errors INTEGER,
                    incoming_drops INTEGER,
                    outgoing_drops INTEGER,
                    latency_ms REAL,
                    packet_loss_percent REAL,
                    latency_probe_status TEXT
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS application_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sample_id INTEGER NOT NULL,
                    application TEXT NOT NULL,
                    download_bytes_per_second REAL,
                    upload_bytes_per_second REAL,
                    total_downloaded_bytes INTEGER,
                    total_uploaded_bytes INTEGER,
                    process_count INTEGER,
                    classification_confidence TEXT,
                    FOREIGN KEY (sample_id) REFERENCES network_samples(id) ON DELETE CASCADE
                )"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_network_samples_timestamp ON network_samples(timestamp)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_application_samples_sample_id ON application_samples(sample_id)"
            )

    def save_snapshot(
        self,
        system_metrics: dict[str, Any] | None,
        application_metrics: list[dict[str, Any]],
        capture_interval_seconds: float = 5.0,
    ) -> int | None:
        if not system_metrics or not system_metrics.get("timestamp"):
            return None

        with self._connection() as connection:
            cursor = connection.execute(
                """INSERT INTO network_samples (
                    timestamp, capture_interval_seconds, sampling_interval_seconds,
                    download_speed_mbps, upload_speed_mbps,
                    total_downloaded_bytes, total_uploaded_bytes,
                    packets_received, packets_sent, incoming_errors, outgoing_errors,
                    incoming_drops, outgoing_drops, latency_ms, packet_loss_percent,
                    latency_probe_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    system_metrics.get("timestamp"),
                    capture_interval_seconds,
                    system_metrics.get("sampling_interval_seconds"),
                    system_metrics.get("download_speed_mbps"),
                    system_metrics.get("upload_speed_mbps"),
                    system_metrics.get("total_downloaded_bytes"),
                    system_metrics.get("total_uploaded_bytes"),
                    system_metrics.get("packets_received"),
                    system_metrics.get("packets_sent"),
                    system_metrics.get("incoming_errors"),
                    system_metrics.get("outgoing_errors"),
                    system_metrics.get("incoming_drops"),
                    system_metrics.get("outgoing_drops"),
                    system_metrics.get("latency_ms"),
                    system_metrics.get("packet_loss_percent"),
                    system_metrics.get("latency_probe_status"),
                ),
            )
            sample_id = int(cursor.lastrowid)
            for app in application_metrics:
                connection.execute(
                    """INSERT INTO application_samples (
                        sample_id, application, download_bytes_per_second,
                        upload_bytes_per_second, total_downloaded_bytes,
                        total_uploaded_bytes, process_count, classification_confidence
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        sample_id,
                        app.get("application", "Other / Unattributed"),
                        app.get("download_bytes_per_second", 0),
                        app.get("upload_bytes_per_second", 0),
                        app.get("total_downloaded_bytes", 0),
                        app.get("total_uploaded_bytes", 0),
                        app.get("process_count", 0),
                        app.get("classification_confidence", "low"),
                    ),
                )
            return sample_id

    def get_samples(self, start_timestamp: str, end_timestamp: str) -> tuple[list[dict], list[dict]]:
        with self._connection() as connection:
            system_rows = connection.execute(
                """SELECT * FROM network_samples
                   WHERE timestamp >= ? AND timestamp <= ?
                   ORDER BY timestamp ASC""",
                (start_timestamp, end_timestamp),
            ).fetchall()
            app_rows = connection.execute(
                """SELECT a.*, n.timestamp, n.capture_interval_seconds
                   FROM application_samples a
                   JOIN network_samples n ON n.id = a.sample_id
                   WHERE n.timestamp >= ? AND n.timestamp <= ?
                   ORDER BY n.timestamp ASC, a.application ASC""",
                (start_timestamp, end_timestamp),
            ).fetchall()
        return ([dict(row) for row in system_rows], [dict(row) for row in app_rows])

    def get_status(self) -> dict[str, Any]:
        with self._connection() as connection:
            count = connection.execute("SELECT COUNT(*) FROM network_samples").fetchone()[0]
            latest = connection.execute("SELECT MAX(timestamp) FROM network_samples").fetchone()[0]
        return {"stored_samples": count, "latest_sample_timestamp": latest, "database_path": str(self.db_path)}
