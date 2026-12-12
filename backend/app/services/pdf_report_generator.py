from datetime import datetime, timezone
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from xml.sax.saxutils import escape

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, KeepTogether


class PDFReportGenerator:
    def __init__(self, output_dir: str | Path):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _clean_ai_line(line: str) -> str:
        line = re.sub(r"^\s{0,3}#{1,6}\s*", "", line)
        line = re.sub(r"(?<!\w)\*{1,3}(?=\S)|(?<=\S)\*{1,3}(?!\w)", "", line)
        return line.strip()

    @staticmethod
    def _chart_bandwidth(analytics: dict, path: Path) -> bool:
        rows = analytics.get("timeseries", [])
        valid = [row for row in rows if row.get("download_speed_mbps") is not None or row.get("upload_speed_mbps") is not None]
        if not valid:
            return False
        x = list(range(len(valid)))
        download = [row.get("download_speed_mbps") for row in valid]
        upload = [row.get("upload_speed_mbps") for row in valid]
        fig, ax = plt.subplots(figsize=(9, 3.2))
        ax.plot(x, download, label="Download (Mbps)", linewidth=1.7)
        ax.plot(x, upload, label="Upload (Mbps)", linewidth=1.7)
        ax.set_title("Network Throughput Over Time")
        ax.set_xlabel("Stored sample")
        ax.set_ylabel("Mbps")
        ax.grid(True, alpha=0.25)
        ax.legend()
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        return True

    @staticmethod
    def _chart_latency(analytics: dict, path: Path) -> bool:
        rows = [(i, row.get("latency_ms")) for i, row in enumerate(analytics.get("timeseries", [])) if row.get("latency_ms") is not None]
        if not rows:
            return False
        fig, ax = plt.subplots(figsize=(9, 2.8))
        ax.plot([r[0] for r in rows], [r[1] for r in rows], marker=".", linewidth=1.5)
        ax.set_title("Network Latency Over Time")
        ax.set_xlabel("Stored sample")
        ax.set_ylabel("Latency (ms)")
        ax.grid(True, alpha=0.25)
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        return True

    @staticmethod
    def _chart_applications(analytics: dict, path: Path) -> bool:
        apps = analytics.get("applications", [])[:10]
        if not apps:
            return False
        apps = list(reversed(apps))
        labels = [item["application"] for item in apps]
        values = [item["estimated_download_mb"] + item["estimated_upload_mb"] for item in apps]
        fig, ax = plt.subplots(figsize=(9, max(3, 0.35 * len(apps))))
        ax.barh(labels, values)
        ax.set_title("Estimated Application Traffic")
        ax.set_xlabel("Estimated transferred data (MB)")
        ax.grid(True, axis="x", alpha=0.25)
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        return True

    @staticmethod
    def _chart_anomalies(analytics: dict, path: Path) -> bool:
        rows = analytics.get("timeseries", [])
        anomalies = analytics.get("anomalies", [])
        if not rows:
            return False
        anomaly_times = {item.get("timestamp") for item in anomalies}
        points = [(i, row.get("download_speed_mbps")) for i, row in enumerate(rows) if row.get("timestamp") in anomaly_times and row.get("download_speed_mbps") is not None]
        values = [row.get("download_speed_mbps") for row in rows if row.get("download_speed_mbps") is not None]
        if not values:
            return False
        fig, ax = plt.subplots(figsize=(9, 2.8))
        ax.plot(range(len(values)), values, label="Download (Mbps)", linewidth=1.5)
        if points:
            ax.scatter([p[0] for p in points], [p[1] for p in points], marker="x", s=55, label="Flagged sample")
        ax.set_title("Download Throughput and Flagged Samples")
        ax.set_xlabel("Stored sample")
        ax.set_ylabel("Mbps")
        ax.grid(True, alpha=0.25)
        ax.legend()
        fig.tight_layout()
        fig.savefig(path, dpi=150)
        plt.close(fig)
        return True

    def generate(self, analytics: dict, ai_result: dict, output_path: str | Path) -> Path:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, fontSize=18, leading=22, spaceAfter=5))
        styles.add(ParagraphStyle(name="SmallNote", parent=styles["BodyText"], fontSize=8, textColor=colors.HexColor("#555555")))
        story = []

        # Paragraph cells wrap long labels, timestamps and evidence instead of
        # allowing raw strings to run into adjacent columns.
        cell_style = ParagraphStyle("TableCell", parent=styles["BodyText"], fontSize=7, leading=8.5, splitLongWords=1, spaceAfter=0)
        header_style = ParagraphStyle("TableHeader", parent=cell_style, textColor=colors.white, fontName="Helvetica-Bold")
        def table_cell(value, header=False):
            return Paragraph(escape(str(value if value is not None else "N/A")), header_style if header else cell_style)

        doc = SimpleDocTemplate(str(output_path), pagesize=A4, rightMargin=42, leftMargin=42, topMargin=42, bottomMargin=42)
        story.append(Paragraph("NETWORK INTELLIGENCE REPORT", styles["ReportTitle"]))
        story.append(Paragraph("AI-assisted analysis of live network measurements", ParagraphStyle("subtitle", parent=styles["BodyText"], alignment=TA_CENTER, textColor=colors.HexColor("#555555"))))
        story.append(Spacer(1, 12))
        story.append(Paragraph(f"Reporting period: {escape(str(analytics.get('period_start') or 'N/A'))} to {escape(str(analytics.get('period_end') or 'N/A'))}", styles["SmallNote"]))
        story.append(Paragraph(f"Stored samples: {analytics.get('sample_count', 0)} | Generated: {datetime.now(timezone.utc).isoformat()}", styles["SmallNote"]))
        story.append(Spacer(1, 12))

        network = analytics.get("network", {})
        rows = [[table_cell(value, True) for value in ["Metric", "Average", "Minimum", "Maximum"]]]
        for label, key, unit in [
            ("Download throughput", "download_mbps", "Mbps"),
            ("Upload throughput", "upload_mbps", "Mbps"),
            ("Latency", "latency_ms", "ms"),
            ("Packet loss", "packet_loss_percent", "%"),
        ]:
            stat = network.get(key, {})
            rows.append([table_cell(value) for value in [label, f"{stat.get('average') if stat.get('average') is not None else 'N/A'} {unit}", f"{stat.get('minimum') if stat.get('minimum') is not None else 'N/A'} {unit}", f"{stat.get('maximum') if stat.get('maximum') is not None else 'N/A'} {unit}"]])
        table = Table(rows, repeatRows=1, colWidths=[2.0 * inch, 1.35 * inch, 1.35 * inch, 1.35 * inch])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C8D0D9")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F6F9")]),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(Paragraph("1. Network Performance Summary", styles["Heading2"]))
        story.append(table)
        story.append(Spacer(1, 12))

        with TemporaryDirectory(prefix="network-report-") as temp_dir:
            temp = Path(temp_dir)
            chart_specs = [
                ("Network Throughput", self._chart_bandwidth, "bandwidth.png"),
                ("Latency", self._chart_latency, "latency.png"),
                ("Application Traffic", self._chart_applications, "applications.png"),
                ("Anomaly Timeline", self._chart_anomalies, "anomalies.png"),
            ]
            chart_items = []
            for title, creator, filename in chart_specs:
                chart_path = temp / filename
                if creator(analytics, chart_path):
                    chart_items.append((title, chart_path))

            if chart_items:
                story.append(Paragraph("2. Network Visualizations", styles["Heading2"]))
                for title, chart_path in chart_items:
                    story.append(KeepTogether([
                        Paragraph(escape(title), styles["Heading3"]),
                        Image(str(chart_path), width=7.0 * inch, height=2.45 * inch, kind="proportional"),
                        Spacer(1, 8),
                    ]))

            story.append(Paragraph("3. Application Usage", styles["Heading2"]))
            apps = analytics.get("applications", [])[:10]
            if apps:
                app_table = [[table_cell(value, True) for value in ["Application", "Est. Download (MB)", "Est. Upload (MB)", "Processes confidence"]]]
                for app in apps:
                    app_table.append([table_cell(value) for value in [
                        app.get("application", "Unknown"),
                        app.get("estimated_download_mb", "N/A"),
                        app.get("estimated_upload_mb", "N/A"),
                        ", ".join(app.get("classification_confidence", [])),
                    ]])
                app_tbl = Table(app_table, repeatRows=1, colWidths=[2.0 * inch, 1.4 * inch, 1.4 * inch, 1.25 * inch])
                app_tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C8D0D9")),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]))
                story.append(app_tbl)
                story.append(Paragraph("Application traffic is estimated from sampled per-process rates and the database capture interval; it may not exactly equal interface-level totals.", styles["SmallNote"]))
            else:
                story.append(Paragraph("No application samples were available in this reporting period.", styles["BodyText"]))

            story.append(Paragraph("4. Detected Anomalies", styles["Heading2"]))
            anomalies = analytics.get("anomalies", [])
            if anomalies:
                anomaly_rows = [[table_cell(value, True) for value in ["Time", "Metric", "Observed", "Severity", "Evidence"]]]
                for item in anomalies[:30]:
                    timestamp = str(item.get("timestamp", ""))
                    # Keep the date and time readable without a long ISO suffix.
                    try:
                        timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).strftime("%d %b %H:%M:%S")
                    except ValueError:
                        pass
                    anomaly_rows.append([table_cell(value) for value in [
                        timestamp, item.get("label", ""), item.get("value", ""),
                        item.get("severity", ""), item.get("evidence", ""),
                    ]])
                anomaly_table = Table(anomaly_rows, repeatRows=1, colWidths=[1.15 * inch, 1.1 * inch, 0.65 * inch, 0.65 * inch, 2.5 * inch])
                anomaly_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C8D0D9")),
                    ("FONTSIZE", (0, 0), (-1, -1), 6.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]))
                story.append(anomaly_table)
            else:
                story.append(Paragraph("No observations met the configured anomaly-detection criteria.", styles["BodyText"]))

            story.append(Paragraph("5. AI Analysis and Recommendations", styles["Heading2"]))
            if ai_result.get("status") == "generated":
                provider = str(ai_result.get("provider", "hosted LLM")).replace("_", " ").title()
                model = ai_result.get("model")
                story.append(Paragraph(escape(f"AI-generated interpretation ({provider}{' — ' + model if model else ''})"), styles["SmallNote"]))
            else:
                story.append(Paragraph("Rule-based fallback analysis — hosted AI generation was unavailable for this report.", styles["SmallNote"]))
                if ai_result.get("notice"):
                    story.append(Paragraph(escape(ai_result["notice"]), styles["SmallNote"]))
            for raw_line in ai_result.get("text", "").splitlines():
                paragraph = self._clean_ai_line(raw_line)
                if paragraph and not re.fullmatch(r"\*{3,}", paragraph):
                    story.append(Paragraph(escape(paragraph), styles["BodyText"]))
                    story.append(Spacer(1, 3))

            story.append(Spacer(1, 12))
            story.append(Paragraph("Methodology and limitations", styles["Heading2"]))
            story.append(Paragraph(
                "System throughput and quality values are based on the monitor's sampled measurements. "
                "Anomaly flags are statistical or threshold-based indicators, not proof of malicious activity. "
                "Application traffic is an estimate based on per-process samples and may omit kernel traffic, "
                "shared services, or processes that could not be attributed confidently.",
                styles["SmallNote"],
            ))

            def footer(canvas, document):
                canvas.saveState()
                canvas.setFont("Helvetica", 8)
                canvas.setFillColor(colors.HexColor("#666666"))
                canvas.drawString(42, 24, "AI Network Intelligence Platform")
                canvas.drawRightString(A4[0] - 42, 24, f"Page {document.page}")
                canvas.restoreState()

            doc.build(story, onFirstPage=footer, onLaterPages=footer)
        return output_path
