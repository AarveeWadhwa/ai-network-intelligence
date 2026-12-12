"""Runtime configuration for the DevSecOps agent service.

All settings come from environment variables (optionally loaded from
backend/.env) so no secret ever needs to live in source control.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(dotenv_path=BACKEND_DIR / ".env")


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AgentSettings:
    repo_root: Path = field(default_factory=lambda: Path(os.getenv("AGENT_REPO_ROOT", REPO_ROOT)).resolve())
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("AGENT_DATA_DIR", BACKEND_DIR / "data" / "agent")).resolve())
    policy_path: Path = field(default_factory=lambda: Path(os.getenv("AGENT_POLICY_PATH", REPO_ROOT / "security-policy.json")))
    rules_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent / "rules")

    # Reasoning engine (reuses the settings already used by the report generator).
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", ""))
    gemini_model: str = field(default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite"))
    llm_timeout: int = field(default_factory=lambda: int(os.getenv("LLM_TIMEOUT_SECONDS", "30")))

    # GitHub integration (all optional; the agent defaults to a safe dry-run).
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    github_repository: str = field(default_factory=lambda: os.getenv("GITHUB_REPOSITORY", ""))
    base_branch: str = field(default_factory=lambda: os.getenv("AGENT_BASE_BRANCH", "main"))
    push_enabled: bool = field(default_factory=lambda: _bool("AGENT_PUSH_ENABLED"))
    merge_enabled: bool = field(default_factory=lambda: _bool("AGENT_ALLOW_MERGE"))

    # Guard rails.
    max_files_per_fix: int = field(default_factory=lambda: int(os.getenv("AGENT_MAX_FILES", "25")))
    max_changed_lines: int = field(default_factory=lambda: int(os.getenv("AGENT_MAX_CHANGED_LINES", "500")))
    max_fix_attempts: int = field(default_factory=lambda: int(os.getenv("AGENT_MAX_FIX_ATTEMPTS", "2")))

    # API authentication for state-changing endpoints (disabled when unset).
    api_token: str = field(default_factory=lambda: os.getenv("AGENT_API_TOKEN", ""))
    cors_origins: tuple[str, ...] = field(default_factory=lambda: tuple(
        o.strip() for o in os.getenv("AGENT_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()))

    # Paths the agent may never modify, regardless of what any finding or LLM says.
    protected_paths: tuple[str, ...] = (".github/", ".git/", ".env", "security-policy.json", "backend/data/")


def get_settings() -> AgentSettings:
    return AgentSettings()
