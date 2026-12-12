from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from app.services.ai_report_generator import AIReportGenerator
from app.services.analytics_engine import AnalyticsEngine
from app.services.metrics_storage import MetricsStorage
from app.services.pdf_report_generator import PDFReportGenerator


class ReportService:
    def __init__(self, storage: MetricsStorage, output_dir: str | Path | None = None):
        self.storage = storage
        self.analytics = AnalyticsEngine()
        self.ai = AIReportGenerator()
        self.output_dir = Path(output_dir) if output_dir else Path(__file__).resolve().parents[2] / "generated_reports"
        self.pdf = PDFReportGenerator(self.output_dir)

    def generate(self, period_minutes: int = 60) -> tuple[Path, dict]:
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=period_minutes)
        system_samples, app_samples = self.storage.get_samples(start.isoformat(), end.isoformat())
        if not system_samples:
            raise ValueError("No stored network samples are available for this period yet. Start monitoring and try again after a few minutes.")

        analytics = self.analytics.analyze(system_samples, app_samples)
        ai_result = self.ai.generate(analytics)
        filename = f"network_intelligence_report_{end.strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}.pdf"
        output_path = self.output_dir / filename
        self.pdf.generate(analytics, ai_result, output_path)
        metadata = {
            "filename": filename,
            "period_minutes": period_minutes,
            "sample_count": analytics["sample_count"],
            "anomaly_count": len(analytics["anomalies"]),
            "ai_status": ai_result["status"],
            "ai_notice": ai_result.get("notice"),
        }
        return output_path, metadata
