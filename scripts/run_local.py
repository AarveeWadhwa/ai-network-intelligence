#!/usr/bin/env python3
"""Start the whole platform on THIS computer with one command (cross-platform).

    python scripts/run_local.py            # then open http://127.0.0.1:8001

It runs the network monitor (port 8000) and the dashboard + DevSecOps agent (port 8001). Running locally is what lets
the monitor read this computer's real network counters; a website running on someone else's server cannot do that.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
URL = "http://127.0.0.1:8001"


def wait_for(url: str, seconds: int = 40) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except OSError:
            time.sleep(0.5)
    return False


def main() -> int:
    if sys.version_info < (3, 10):
        print("Python 3.10 or newer is required.")
        return 1
    try:
        import fastapi, psutil, uvicorn  # noqa: F401, E401
    except ImportError:
        print("Install the dependencies first:  pip install -r backend/requirements.txt")
        return 1
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    procs = [
        subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--log-level", "warning"], cwd=BACKEND, env=env),
        subprocess.Popen([sys.executable, "-m", "uvicorn", "app.agent.main:app", "--host", "127.0.0.1", "--port", "8001", "--log-level", "warning"], cwd=BACKEND, env=env),
    ]

    def stop(*_: object) -> None:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()

    signal.signal(signal.SIGINT, lambda *a: (stop(), sys.exit(0)))
    signal.signal(signal.SIGTERM, lambda *a: (stop(), sys.exit(0)))
    if not wait_for(f"{URL}/health"):
        print("The assistant did not start. Run it directly to see the error:  cd backend && uvicorn app.agent.main:app --port 8001")
        stop()
        return 1
    if not (ROOT / "frontend" / "dist").is_dir():
        print("Note: the dashboard is not built. Download a release package, or run:  cd frontend && npm install && npm run build")
    print(f"\n  Network Intelligence is running:  {URL}\n  Press Ctrl+C to stop.\n")
    if os.getenv("NO_BROWSER") != "1":
        webbrowser.open(URL)
    while all(p.poll() is None for p in procs):
        time.sleep(1)
    stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
