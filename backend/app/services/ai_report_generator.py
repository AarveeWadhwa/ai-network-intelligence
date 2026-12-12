import json
import os
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from dotenv import load_dotenv


class AIReportGenerator:
    """Optional hosted-LLM report writer with a transparent local fallback.

    Provider selection is configuration-driven so another hosted provider can be
    added without changing the report pipeline. No local model is downloaded.
    """

    SYSTEM_INSTRUCTIONS = (
        "You are a network performance analyst. Use only the supplied measurements. "
        "Do not invent metrics, causes, or security conclusions. Distinguish observed facts "
        "from hypotheses. If evidence is insufficient, say so. Return concise, professional "
        "plain text with these headings: Executive Summary, Key Findings, Anomaly Interpretation, "
        "Recommended Actions. Recommendations must be diagnostic and proportionate."
    )

    def __init__(self):
        env_path = Path(__file__).resolve().parents[2] / ".env"
        load_dotenv(dotenv_path=env_path)
        self.provider = os.getenv("LLM_PROVIDER", "gemini").strip().lower()
        self.model = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
        self.timeout = int(os.getenv("LLM_TIMEOUT_SECONDS", "30"))

    def generate(self, analytics: dict[str, Any]) -> dict[str, Any]:
        if self.provider != "gemini":
            return self._fallback(analytics, f"Unsupported LLM_PROVIDER: {self.provider}.", "not_configured")
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            return self._fallback(analytics, "GEMINI_API_KEY is not configured.", "not_configured")

        payload = {
            "period_start": analytics.get("period_start"),
            "period_end": analytics.get("period_end"),
            "sample_count": analytics.get("sample_count"),
            "network": analytics.get("network"),
            "applications": analytics.get("applications", [])[:10],
            "anomalies": analytics.get("anomalies", [])[:25],
        }
        body = {
            "system_instruction": {"parts": [{"text": self.SYSTEM_INSTRUCTIONS}]},
            "contents": [{"role": "user", "parts": [{
                "text": "Write a network intelligence report from this measured data.\n" +
                        json.dumps(payload, ensure_ascii=False, default=str)
            }]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1200},
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        request = Request(url, data=json.dumps(body).encode("utf-8"), headers={
            "Content-Type": "application/json", "x-goog-api-key": api_key,
        }, method="POST")
        try:
            with urlopen(request, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
            parts = result.get("candidates", [{}])[0].get("content", {}).get("parts", [])
            content = "\n".join(part.get("text", "") for part in parts if part.get("text"))
            if not content.strip():
                raise ValueError("Gemini returned an empty response")
            return {"text": content.strip(), "status": "generated", "provider": "gemini",
                    "model": self.model, "notice": None}
        except (HTTPError, URLError, TimeoutError, ValueError, KeyError, IndexError, json.JSONDecodeError) as error:
            # Avoid exposing request URLs, credentials, or provider response bodies in reports.
            reason = f"Gemini request unavailable: {type(error).__name__}."
            return self._fallback(analytics, reason, "api_unavailable")
        except Exception as error:
            return self._fallback(analytics, f"LLM request unavailable: {type(error).__name__}.", "api_unavailable")

    @staticmethod
    def _fallback(analytics: dict[str, Any], reason: str, status: str) -> dict[str, Any]:
        network = analytics.get("network", {})
        anomalies = analytics.get("anomalies", [])
        lines = [
            "Executive Summary",
            f"The report covers {analytics.get('sample_count', 0)} stored network samples.",
            "",
            "Key Findings",
        ]
        for label, key, unit in [
            ("Average download throughput", "download_mbps", "Mbps"),
            ("Average upload throughput", "upload_mbps", "Mbps"),
            ("Average latency", "latency_ms", "ms"),
            ("Average packet loss", "packet_loss_percent", "%"),
        ]:
            value = network.get(key, {}).get("average")
            lines.append(f"{label}: {value if value is not None else 'not available'} {unit}")
        lines.extend(["", "Anomaly Interpretation"])
        if anomalies:
            lines.append(f"The analytics engine flagged {len(anomalies)} observation(s) for investigation. These are statistical or threshold-based indicators, not proof of a fault or malicious activity.")
            for anomaly in anomalies[:8]:
                lines.append(f"- {anomaly.get('label')}: {anomaly.get('value')} at {anomaly.get('timestamp')} ({anomaly.get('severity')} priority).")
        else:
            lines.append("No anomalies met the configured detection criteria in the available samples. This does not guarantee that the network is free of issues.")
        lines.extend(["", "Recommended Actions",
            "- Compare flagged periods with user activity and application launches.",
            "- Investigate repeated latency or packet-loss events using additional network diagnostics.",
            "- Collect a longer baseline before drawing conclusions from short monitoring windows.",
        ])
        return {"text": "\n".join(lines), "status": status, "provider": "local_fallback",
                "model": None, "notice": reason}
