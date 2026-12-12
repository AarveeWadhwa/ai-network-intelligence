"""Standalone DevSecOps agent service (also serves the dashboard and proxies the network monitor).

    uvicorn app.agent.main:app --port 8001

Runs next to (and independently of) the network-monitoring backend so the existing service is untouched.
When a built dashboard exists (frontend/dist, or AGENT_STATIC_DIR) it is served at "/" and the monitor's API is
reachable under "/monitor-api", so users only need to open one address.
"""
import os
import urllib.error
import urllib.request
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from app.agent.api import router
from app.agent.config import REPO_ROOT, get_settings

app = FastAPI(title="AI DevSecOps Agent", version="1.1.0",
              description="Autonomous, human-supervised security remediation agent (Gemini reasoning + Semgrep/Gitleaks/Trivy).")
app.add_middleware(CORSMiddleware, allow_origins=list(get_settings().cors_origins), allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type", "X-Agent-Token"])
app.include_router(router, prefix="/api")

MONITOR_URL = os.getenv("MONITOR_URL", "http://127.0.0.1:8000").rstrip("/")
STATIC_DIR = Path(os.getenv("AGENT_STATIC_DIR", REPO_ROOT / "frontend" / "dist"))
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):          # Swagger UI loads scripts from a CDN
        response.headers.setdefault("Content-Security-Policy", CSP)
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "healthy", "service": "devsecops-agent"}


def _forward(method: str, path: str, query: str, body: bytes | None, content_type: str | None):
    request = urllib.request.Request(f"{MONITOR_URL}/{path}" + (f"?{query}" if query else ""), data=body, method=method,
                                     headers={"Content-Type": content_type} if content_type else {})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read(), dict(error.headers)


@app.api_route("/monitor-api/{path:path}", methods=["GET", "POST"], include_in_schema=False)
async def monitor_proxy(path: str, request: Request):
    """Fixed-target proxy to the network monitor (no user-controlled host, only its /api and /health paths)."""
    if not (path == "health" or path.startswith("api/")) or ".." in path:
        return JSONResponse({"detail": "not found"}, status_code=404)
    body = await request.body() if request.method == "POST" else None
    try:
        status, data, headers = await run_in_threadpool(_forward, request.method, path, request.url.query, body, request.headers.get("content-type"))
    except (urllib.error.URLError, TimeoutError, OSError):
        return JSONResponse({"detail": "The network monitor is not running."}, status_code=502)
    passthrough = {k: v for k, v in headers.items() if k.lower().startswith("x-") or k.lower() in {"content-disposition"}}
    return Response(content=data, status_code=status, media_type=headers.get("Content-Type"), headers=passthrough)


if STATIC_DIR.is_dir():                                                        # must be registered last
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")
