# Hosted LLM report analysis (Gemini)

The report pipeline uses Google's Gemini Developer API over HTTPS. It does not download or run a local model, and it sends only aggregated network analytics, the top 10 application summaries, and up to 25 detected anomaly records. It does not send process command lines or raw packet contents.

1. Create an API key in Google AI Studio.
2. In this backend folder, copy `.env.example` to `.env`.
3. Set `GEMINI_API_KEY` in `.env`; keep the key private and do not commit `.env`.
4. Start/restart the backend.
5. Generate a report. Its metadata and PDF identify whether Gemini generated the analysis or the rule-based fallback was used.

Configuration: `LLM_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.1-flash-lite`, and `LLM_TIMEOUT_SECONDS=30`. If the key is missing, the API is unavailable, or the request fails, report generation continues with the clearly labelled local rule-based fallback.

Free-tier availability, quotas, and data-use terms can change and depend on the Google account/project. Check Google's current Gemini API pricing and terms before using sensitive or production data.
