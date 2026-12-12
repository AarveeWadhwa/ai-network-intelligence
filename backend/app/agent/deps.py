"""Helpers for dependency ecosystems that need a tool run after the edit."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def refresh_npm_lock(directory: Path, timeout: int = 300) -> tuple[bool, str]:
    """Regenerate package-lock.json after package.json changed (no scripts executed, no packages installed)."""
    npm = shutil.which("npm")
    if not npm:
        return False, "npm is not installed on the server, so package-lock.json was not refreshed and the dependency fix cannot be proven"
    if not (directory / "package-lock.json").exists():
        return True, "no package-lock.json to refresh"
    cmd = [npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
    try:
        proc = subprocess.run(cmd, cwd=directory, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"npm could not refresh package-lock.json ({type(error).__name__})"
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["unknown error"]
        return False, f"npm could not refresh package-lock.json: {tail[0][:160]}"
    return True, "package-lock.json refreshed"
