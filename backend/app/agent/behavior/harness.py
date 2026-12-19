#!/usr/bin/env python3
"""Resource harness: runs ONE program, samples its CPU / memory / process count, and records what happened.

Pure standard library (psutil is used when present, /proc otherwise) so it can run inside a bare
python:3.12-slim container. It never imports or evaluates the program; it only launches it as a child process.

Usage:  harness.py --out DIR --timeout SECONDS [--interval S] [--rlimit-as-mb N] [--rlimit-nproc N] -- CMD...
Writes: DIR/samples.jsonl (streamed, survives a kill) and DIR/result.json (final summary).
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    import psutil  # type: ignore
except ImportError:                                           # pragma: no cover - exercised inside bare containers
    psutil = None

PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
TICKS = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


def _proc_children(pid: int) -> list[int]:
    out = []
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/stat") as fh:
                    parts = fh.read().rsplit(")", 1)[1].split()
                if int(parts[1]) == pid:
                    out.append(int(entry))
            except (OSError, IndexError, ValueError):
                continue
    except OSError:
        pass
    return out


def tree_stats(root: int) -> tuple[float, int, int]:
    """(cumulative cpu seconds, rss bytes, process count) for root and all descendants."""
    if psutil is not None:
        try:
            parent = psutil.Process(root)
            procs = [parent] + parent.children(recursive=True)
        except psutil.Error:
            return 0.0, 0, 0
        cpu = rss = n = 0
        for p in procs:
            try:
                t = p.cpu_times()
                cpu += t.user + t.system
                try:                                           # proportional memory: shared pages are not counted once per process
                    full = p.memory_full_info()
                    rss += getattr(full, "pss", None) or getattr(full, "uss", None) or full.rss
                except (psutil.Error, AttributeError):
                    rss += p.memory_info().rss
                n += 1
            except psutil.Error:
                continue
        return float(cpu), int(rss), n
    cpu = rss = n = 0
    stack, seen = [root], set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        try:
            with open(f"/proc/{pid}/stat") as fh:
                parts = fh.read().rsplit(")", 1)[1].split()
            cpu += (int(parts[11]) + int(parts[12])) / TICKS
            try:                                               # Pss = proportional share of shared pages
                with open(f"/proc/{pid}/smaps_rollup") as fh:
                    rss += next(int(line.split()[1]) for line in fh if line.startswith("Pss:")) * 1024
            except (OSError, StopIteration, ValueError):
                with open(f"/proc/{pid}/statm") as fh:
                    rss += int(fh.read().split()[1]) * PAGE
            n += 1
            stack.extend(_proc_children(pid))
        except (OSError, IndexError, ValueError):
            continue
    return float(cpu), int(rss), n


def tail(path: Path, limit: int = 4000) -> tuple[str, int]:
    size = path.stat().st_size if path.exists() else 0
    if not size:
        return "", 0
    with open(path, "rb") as fh:
        fh.seek(max(0, size - limit))
        return fh.read().decode("utf-8", "replace"), size


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--interval", type=float, default=0.25)
    ap.add_argument("--rlimit-as-mb", type=int, default=0)
    ap.add_argument("--rlimit-nproc", type=int, default=0)
    ap.add_argument("--rlimit-fsize-mb", type=int, default=256)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    if not cmd:
        print("no command given", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="harness-"))
    so, se = work / "stdout", work / "stderr"

    def limits() -> None:                                      # runs in the child before exec
        import resource
        if args.rlimit_as_mb:
            try:
                cap = args.rlimit_as_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
            except (OSError, ValueError):
                pass
        if args.rlimit_nproc:
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (args.rlimit_nproc, args.rlimit_nproc))
            except (OSError, ValueError):
                pass
        try:
            fs = args.rlimit_fsize_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (fs, fs))
        except (OSError, ValueError):
            pass
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (OSError, ValueError):
            pass

    started = time.monotonic()
    with open(so, "wb") as fo, open(se, "wb") as fe:
        try:
            child = subprocess.Popen(cmd, stdout=fo, stderr=fe, stdin=subprocess.DEVNULL, start_new_session=True, preexec_fn=limits, shell=False)
        except OSError as error:
            (out / "result.json").write_text(json.dumps({"launch_error": f"{type(error).__name__}: {error}", "exit_code": None, "duration_s": 0}))
            return 0
        samples_fh = open(out / "samples.jsonl", "w")
        prev_cpu, prev_t, timed_out, peak_rss, peak_procs = 0.0, started, False, 0, 0
        while True:
            time.sleep(args.interval)
            now = time.monotonic()
            code = child.poll()
            cpu, rss, nprocs = tree_stats(child.pid)
            dt = max(now - prev_t, 1e-6)
            pct = max(0.0, (cpu - prev_cpu) / dt * 100.0) if cpu >= prev_cpu else 0.0
            prev_cpu, prev_t = cpu, now
            peak_rss, peak_procs = max(peak_rss, rss), max(peak_procs, nprocs)
            sample = {"t": round(now - started, 2), "cpu": round(pct, 1), "rss_mb": round(rss / 1048576, 1), "procs": nprocs}
            samples_fh.write(json.dumps(sample) + "\n")
            samples_fh.flush()
            if code is not None:
                break
            if now - started >= args.timeout:
                timed_out = True
                break
        samples_fh.close()
        if timed_out or child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    code = child.returncode
    stdout_tail, stdout_size = tail(so)
    stderr_tail, stderr_size = tail(se)
    result = {"exit_code": code if code is None or code >= 0 else None, "signal": -code if code is not None and code < 0 else None,
              "timed_out": timed_out, "duration_s": round(time.monotonic() - started, 2), "peak_rss_mb": round(peak_rss / 1048576, 1),
              "peak_procs": peak_procs, "stdout_bytes": stdout_size, "stderr_bytes": stderr_size, "stdout_tail": stdout_tail[-2000:],
              "stderr_tail": stderr_tail[-2000:], "sampler": "psutil" if psutil else "/proc"}
    (out / "result.json").write_text(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
