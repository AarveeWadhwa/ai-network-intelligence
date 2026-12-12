"""Build and summarise program-behaviour reports."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from app.agent.behavior.sandbox import Limits, analyze_program, choose_backend, find_entry
from app.agent.models import utc_now

VERDICTS = {
    "critical": ("dangerous", "Dangerous: do not run this on a real machine"),
    "high": ("suspicious", "Suspicious: heavy resource use"),
    "medium": ("review", "Needs review"),
    "low": ("clean", "No serious problems seen"),
    "none": ("clean", "Looks well behaved"),
}


def verdict_for(severities: list[str]) -> dict[str, str]:
    for level in ("critical", "high", "medium", "low"):
        if level in severities:
            key, label = VERDICTS[level]
            return {"key": key, "label": label}
    key, label = VERDICTS["none"]
    return {"key": key, "label": label}


def program_folders(path: Path) -> list[Path]:
    path = Path(path)
    if find_entry(path):
        return [path]
    return sorted(d for d in path.iterdir() if d.is_dir() and not d.name.startswith((".", "_")))


def analyze_directory(path: Path, limits: Limits | None = None, backend: str = "auto") -> dict[str, Any]:
    limits = limits or Limits()
    resolved = choose_backend(backend)
    programs = [analyze_program(folder, limits, resolved) for folder in program_folders(path)]
    return {"schema_version": "1.0", "generated_at": utc_now(), "backend": resolved, "limits": asdict(limits), "programs": programs}
