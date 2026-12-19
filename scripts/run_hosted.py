#!/usr/bin/env python3
"""Run the monitor and public dashboard/agent in one hosted container."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "backend" if (ROOT / "backend" / "app").is_dir() else ROOT


def main() -> int:
    port = os.getenv("PORT", "10000")
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "MONITOR_URL": "http://127.0.0.1:8000"}
    processes = [
        subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
            cwd=APP_DIR,
            env=env,
        ),
        subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.agent.main:app", "--host", "0.0.0.0", "--port", port],
            cwd=APP_DIR,
            env=env,
        ),
    ]

    stopping = False

    def stop(*_: object) -> None:
        nonlocal stopping
        stopping = True
        for process in processes:
            if process.poll() is None:
                process.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        while not stopping:
            for process in processes:
                code = process.poll()
                if code is not None:
                    stop()
                    return code or 1
            time.sleep(0.5)
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
