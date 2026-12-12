"""Program submissions: store, analyse (static scan + sandboxed run) and list results.

Uploads are OFF by default (AGENT_ALLOW_PROGRAM_UPLOAD). Even when on, a program is only *executed* inside the
Docker sandbox (or locally when the operator explicitly opted in for trusted code). Otherwise it is analysed
statically only and the result says so.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import threading
import uuid
from pathlib import Path
from typing import Any

from app.agent.behavior.report import analyze_directory, verdict_for
from app.agent.behavior.sandbox import Limits, SandboxUnavailable, choose_backend, docker_usable
from app.agent.config import AgentSettings
from app.agent.models import Finding, utc_now
from app.agent.normalizer import run_all_scanners
from app.agent.scanners import parsers

MAX_CODE_BYTES = 200_000
NAME_RE = re.compile(r"[^A-Za-z0-9_.\- ]+")


class ProgramError(Exception):
    pass


def _flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


class ProgramStore:
    def __init__(self, settings: AgentSettings):
        self.settings = settings
        self.results = settings.data_dir / "behavior"
        self.uploads = settings.data_dir / "submissions"
        self.results.mkdir(parents=True, exist_ok=True)
        self._busy = threading.Lock()

    # ---------------------------------------------------------- capabilities
    def capabilities(self) -> dict[str, Any]:
        upload = _flag("AGENT_ALLOW_PROGRAM_UPLOAD")
        if docker_usable():
            execution, reason = "docker", "Programs run inside an isolated Docker sandbox (no network, memory/CPU/process limits)."
        elif _flag("AGENT_ALLOW_LOCAL_EXEC"):
            execution, reason = "local", "Docker is not available; programs run locally WITHOUT network isolation (development mode, trusted code only)."
        else:
            execution, reason = "none", "Docker is not available, so programs are only scanned statically here. Submit through GitHub to run them in the pipeline's isolated runner."
        return {"upload_enabled": upload, "execution": execution, "reason": reason,
                "upload_note": None if upload else "Uploading is switched off on this server (AGENT_ALLOW_PROGRAM_UPLOAD). Put programs in the submissions/ folder and push them to GitHub instead.",
                "max_code_kb": MAX_CODE_BYTES // 1000, "languages": ["python", "shell"]}

    # ------------------------------------------------------------- queries
    def list(self) -> list[dict[str, Any]]:
        out = []
        for path in sorted(self.results.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:100]:
            try:
                d = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            out.append({k: d.get(k) for k in ("id", "name", "source", "created_at", "status", "executed", "backend", "verdict", "counts", "note", "github")})
        return out

    def get(self, ident: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"[\w\-]{3,80}", ident):
            return None
        path = self.results / f"{ident}.json"
        return json.loads(path.read_text()) if path.is_file() else None

    def _save(self, record: dict[str, Any]) -> None:
        (self.results / f"{record['id']}.json").write_text(json.dumps(record, default=str))

    # -------------------------------------------------------------- submit
    def submit(self, name: str, code: str, language: str = "python") -> dict[str, Any]:
        caps = self.capabilities()
        if not caps["upload_enabled"]:
            raise ProgramError(caps["upload_note"])
        if language not in caps["languages"]:
            raise ProgramError("Only Python and shell programs are supported right now.")
        if not code.strip():
            raise ProgramError("The program is empty.")
        if len(code.encode("utf-8")) > MAX_CODE_BYTES:
            raise ProgramError(f"The program is larger than {MAX_CODE_BYTES // 1000} KB.")
        if not self._busy.acquire(blocking=False):
            raise ProgramError("Another program is being analysed. Try again in a moment.")
        ident = f"prog-{uuid.uuid4().hex[:8]}"
        clean = NAME_RE.sub("", name).strip(" .-_")[:60] or "program"
        folder = self.uploads / ident
        folder.mkdir(parents=True)
        (folder / ("main.sh" if language == "shell" else "main.py")).write_text(code, encoding="utf-8")
        record = {"id": ident, "name": clean, "source": "upload", "created_at": utc_now(), "status": "running", "executed": False,
                  "verdict": None, "counts": {}, "programs": [], "findings": [], "note": None}
        self._save(record)
        threading.Thread(target=self._analyse, args=(record, folder), daemon=True, name=ident).start()
        return {"id": ident, "status": "running"}

    def _analyse(self, record: dict[str, Any], folder: Path) -> None:
        try:
            findings: list[Finding] = []
            static = run_all_scanners(folder, self.settings.data_dir / "scans" / record["id"], self.settings.rules_dir, include_trivy=False)
            findings += static.findings
            record["static_tools"] = [t.model_dump() for t in static.tools]
            try:
                backend = choose_backend("auto")
            except SandboxUnavailable:
                try:
                    backend = choose_backend("local")
                except SandboxUnavailable as error:
                    backend = None
                    record["note"] = f"{error} The program was only scanned statically; it was not run."
            if backend:
                report = analyze_directory(folder, Limits(), backend)
                record.update(backend=backend, executed=any(p.get("executed") for p in report["programs"]), programs=report["programs"], limits=report["limits"])
                findings += parsers.parse_behavior(report, folder)
            record["findings"] = [f.model_dump(mode="json") for f in findings]
            record["counts"] = {s: sum(1 for f in findings if f.severity.value == s) for s in ("critical", "high", "medium", "low", "info")}
            record["verdict"] = verdict_for([f.severity.value for f in findings])
            record["status"] = "done"
        except Exception as error:                                   # noqa: BLE001 - recorded for the user
            record.update(status="error", error=f"{type(error).__name__}: {str(error)[:200]}")
        finally:
            self._save(record)
            shutil.rmtree(folder, ignore_errors=True)               # never keep submitted code around
            self._busy.release()

    # ------------------------------------------------------- GitHub import
    def import_ci_report(self, report: dict[str, Any], github: dict[str, Any]) -> str:
        ident = f"ci-{github['run_id']}"
        findings = parsers.parse_behavior(report, None)
        sev = [f.severity.value for f in findings]
        record = {"id": ident, "name": f"GitHub check {str(github.get('sha', ''))[:7]}", "source": "github", "created_at": report.get("generated_at") or utc_now(),
                  "status": "done", "executed": any(p.get("executed") for p in report.get("programs", [])), "backend": report.get("backend"),
                  "programs": report.get("programs", []), "findings": [f.model_dump(mode="json") for f in findings], "limits": report.get("limits"),
                  "counts": {s: sev.count(s) for s in ("critical", "high", "medium", "low", "info")}, "verdict": verdict_for(sev), "github": github, "note": None}
        self._save(record)
        return ident
