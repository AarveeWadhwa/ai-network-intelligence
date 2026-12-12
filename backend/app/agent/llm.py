"""Gemini client used as the agent's reasoning engine.

* Uses only the standard library (same transport style as the existing report generator).
* Returns ``None`` on any failure so callers can fall back to deterministic logic.
* Never logs request bodies, response bodies, URLs or credentials.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.agent.config import AgentSettings


class GeminiClient:
    def __init__(self, settings: AgentSettings):
        self.api_key = settings.gemini_api_key
        self.model = settings.gemini_model
        self.timeout = settings.llm_timeout
        self.last_error: str | None = None

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def generate_json(self, system: str, prompt: str, max_tokens: int = 3000) -> dict[str, Any] | None:
        if not self.available:
            self.last_error = "GEMINI_API_KEY not configured"
            return None
        body = {
            "system_instruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": max_tokens,
                                 "responseMimeType": "application/json"},
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"
        for attempt in range(2):
            request = Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                              headers={"Content-Type": "application/json", "x-goog-api-key": self.api_key})
            try:
                with urlopen(request, timeout=self.timeout) as response:
                    result = json.loads(response.read().decode("utf-8"))
                parts = result.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                text = "".join(p.get("text", "") for p in parts).strip()
                text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
                parsed = json.loads(text)
                if not isinstance(parsed, dict):
                    raise ValueError("response is not a JSON object")
                self.last_error = None
                return parsed
            except HTTPError as error:
                self.last_error = f"HTTP {error.code}"
                if error.code in {429, 500, 502, 503} and attempt == 0:
                    time.sleep(2)
                    continue
                return None
            except (URLError, TimeoutError, ValueError, KeyError, IndexError, json.JSONDecodeError, OSError) as error:
                self.last_error = type(error).__name__
                return None
        return None
