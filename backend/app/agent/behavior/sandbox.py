"""Run a submitted program under strict limits and report what it did to the machine.

Backends
--------
docker  (use this for anything you do not trust): no network, read-only filesystem, non-root user, all
        capabilities dropped, memory / CPU / process caps enforced by the kernel (cgroups). This is what CI uses.
local   (development only, opt-in via AGENT_ALLOW_LOCAL_EXEC=true): plain child process with rlimits and a scrubbed
        environment. It does NOT isolate the network or filesystem; never use it for code you do not trust.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from app.agent.behavior.detectors import detect

HARNESS = Path(__file__).with_name("harness.py")
ENTRY_CANDIDATES = ("main.py", "app.py", "run.py", "program.py", "__main__.py", "main.sh", "run.sh")
IMAGE = os.getenv("AGENT_SANDBOX_IMAGE", "python:3.12-slim")


@dataclass
class Limits:
    timeout_s: int = 20
    memory_mb: int = 512
    cpus: float = 1.0
    pids: int = 128
    interval_s: float = 0.25


class SandboxUnavailable(Exception):
    pass


def docker_usable() -> bool:
    exe = shutil.which("docker")
    if not exe:
        return False
    try:
        return subprocess.run([exe, "info"], capture_output=True, timeout=15, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def choose_backend(requested: str = "auto") -> str:
    if requested == "docker":
        if not docker_usable():
            raise SandboxUnavailable("Docker is not available, so the program cannot be run safely.")
        return "docker"
    if requested == "local":
        if os.getenv("AGENT_ALLOW_LOCAL_EXEC", "").lower() not in {"1", "true", "yes"}:
            raise SandboxUnavailable("Local execution is off. Set AGENT_ALLOW_LOCAL_EXEC=true to allow it for trusted code on a development machine.")
        return "local"
    if docker_usable():
        return "docker"
    raise SandboxUnavailable("Docker is not available. Install Docker, or submit the program through GitHub where the pipeline runs it in an isolated runner.")


def find_entry(program: Path) -> tuple[str, list[str]] | None:
    """Return (entry file relative to the program folder, command) or None."""
    manifest = program / "program.json"
    if manifest.is_file():
        try:
            entry = json.loads(manifest.read_text())["entry"]
            if (program / entry).is_file() and ".." not in Path(entry).parts:
                return entry, _command_for(entry)
        except (ValueError, KeyError, OSError):
            pass
    for name in ENTRY_CANDIDATES:
        if (program / name).is_file():
            return name, _command_for(name)
    py = sorted(p.name for p in program.glob("*.py"))
    return (py[0], _command_for(py[0])) if len(py) == 1 else None


def _command_for(entry: str) -> list[str]:
    return ["sh", entry] if entry.endswith(".sh") else ["python", "-u", entry]


def _run_local(program: Path, cmd: list[str], limits: Limits, out: Path) -> None:
    clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(out), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}   # no API keys leak in
    cmd = [sys.executable if c == "python" else c for c in cmd]
    harness = [sys.executable, str(HARNESS), "--out", str(out), "--timeout", str(limits.timeout_s), "--interval", str(limits.interval_s),
               "--rlimit-as-mb", str(limits.memory_mb * 2), "--rlimit-nproc", "0", "--", *cmd]
    subprocess.run(harness, cwd=program, env=clean_env, capture_output=True, timeout=limits.timeout_s + 30, check=False)


def _run_docker(program: Path, cmd: list[str], limits: Limits, out: Path) -> int:
    name = f"sandbox-{uuid.uuid4().hex[:10]}"
    out.chmod(0o777)
    docker = ["docker", "run", "--rm", "--name", name, "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
              "--memory", f"{limits.memory_mb}m", "--memory-swap", f"{limits.memory_mb}m", "--cpus", str(limits.cpus), "--pids-limit", str(limits.pids),
              "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp",
              "-v", f"{program.resolve()}:/work:ro", "-v", f"{HARNESS.parent.resolve()}:/harness:ro", "-v", f"{out.resolve()}:/out:rw", "-w", "/work",
              IMAGE, "python", "/harness/harness.py", "--out", "/out", "--timeout", str(limits.timeout_s), "--interval", str(limits.interval_s), "--", *cmd]
    try:
        proc = subprocess.run(docker, capture_output=True, text=True, timeout=limits.timeout_s + 90, check=False, shell=False)
        return proc.returncode
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True, check=False, shell=False)
        return 124
def analyze_program(program: Path, limits: Limits | None = None, backend: str = "auto") -> dict[str, Any]:
    """Run one program folder in the sandbox and return a report entry (samples + findings)."""
    limits = limits or Limits()
    program = Path(program).resolve()
    backend = choose_backend(backend)
    found = find_entry(program)
    entry_path = (program / found[0]) if found else program
    base = {"name": program.name, "path": str(program), "backend": backend, "limits": asdict(limits)}
    if not found:
        return {**base, "language": "unknown", "entry": None, "result": {}, "samples": [], "executed": False,
                "findings": [], "note": "No entry file found (main.py, app.py, run.py or main.sh), so the program was not run."}
    entry, cmd = found
    out = Path(tempfile.mkdtemp(prefix="sandbox-out-"))
    try:
        code = 0
        if backend == "docker":
            code = _run_docker(program, cmd, limits, out)
        else:
            _run_local(program, cmd, limits, out)
        result: dict[str, Any] = {}
        if (out / "result.json").exists():
            result = json.loads((out / "result.json").read_text())
        else:                                                    # the container died before the harness could write a summary
            result = {"exit_code": None, "signal": 9 if code == 137 else None, "timed_out": code == 124, "duration_s": limits.timeout_s if code == 124 else 0,
                      "stderr_tail": "The sandbox container was killed (exit code %s), usually because it ran out of memory." % code}
        samples = []
        if (out / "samples.jsonl").exists():
            samples = [json.loads(l) for l in (out / "samples.jsonl").read_text().splitlines() if l.strip()]
        if code == 137 and samples:
            result["signal"] = 9
            result["stderr_tail"] = (result.get("stderr_tail") or "") + " [sandbox: killed for exceeding its memory limit]"
            result.setdefault("peak_rss_mb", max(s["rss_mb"] for s in samples))
        findings = detect(result, samples, asdict(limits))
        return {**base, "language": "shell" if entry.endswith(".sh") else "python", "entry": entry, "entry_path": str(entry_path), "result": result,
                "samples": samples[:2000], "executed": True, "findings": findings}
    finally:
        shutil.rmtree(out, ignore_errors=True)
