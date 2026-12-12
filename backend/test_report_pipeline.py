from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from app.services.ai_report_generator import AIReportGenerator
from app.services.analytics_engine import AnalyticsEngine
from app.services.metrics_storage import MetricsStorage
from app.services.pdf_report_generator import PDFReportGenerator


def test_report_pipeline():
    with TemporaryDirectory(prefix="network-report-test-") as temp:
        root = Path(temp)
        storage = MetricsStorage(root / "test.db")
        now = datetime.now(timezone.utc)

        for index in range(20):
            timestamp = (now - timedelta(seconds=(19 - index) * 5)).isoformat()
            download = 10.0 if index != 15 else 80.0
            system = {
                "timestamp": timestamp,
                "sampling_interval_seconds": 1.0,
                "download_speed_mbps": download,
                "upload_speed_mbps": 2.0 + (index % 3),
                "total_downloaded_bytes": 100000 + index * 1000,
                "total_uploaded_bytes": 20000 + index * 100,
                "packets_received": 1000 + index * 10,
                "packets_sent": 800 + index * 8,
                "incoming_errors": 0,
                "outgoing_errors": 0,
                "incoming_drops": 0,
                "outgoing_drops": 0,
                "latency_ms": 25.0 if index != 17 else 120.0,
                "packet_loss_percent": 0.0,
                "latency_probe_status": "success",
            }
            applications = [{
                "application": "Visual Studio Code",
                "download_bytes_per_second": 500.0 + index,
                "upload_bytes_per_second": 100.0,
                "total_downloaded_bytes": 50000 + index * 500,
                "total_uploaded_bytes": 10000 + index * 100,
                "process_count": 3,
                "classification_confidence": "high",
            }]
            storage.save_snapshot(system, applications, 5.0)

        start = (now - timedelta(minutes=5)).isoformat()
        end = (now + timedelta(seconds=1)).isoformat()
        system_rows, app_rows = storage.get_samples(start, end)
        assert len(system_rows) == 20, len(system_rows)
        assert len(app_rows) == 20, len(app_rows)

        analytics = AnalyticsEngine().analyze(system_rows, app_rows)
        assert analytics["sample_count"] == 20
        assert analytics["applications"][0]["application"] == "Visual Studio Code"
        assert len(analytics["anomalies"]) >= 1

        ai_result = AIReportGenerator().generate(analytics)
        assert ai_result["status"] in {"not_configured", "api_unavailable", "generated"}

        pdf_path = root / "sample-report.pdf"
        PDFReportGenerator(root).generate(analytics, ai_result, pdf_path)
        assert pdf_path.exists() and pdf_path.stat().st_size > 1000
        assert pdf_path.read_bytes().startswith(b"%PDF")

        print("PASS: SQLite storage saved and retrieved 20 system and application samples.")
        print(f"PASS: Analytics generated; detected anomalies: {len(analytics['anomalies'])}.")
        print(f"PASS: AI report status: {ai_result['status']}.")
        print(f"PASS: PDF report generated ({pdf_path.stat().st_size} bytes) with chart generation.")
        print("PASS: Report pipeline test completed.")
