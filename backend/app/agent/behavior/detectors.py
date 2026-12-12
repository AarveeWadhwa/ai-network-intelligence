"""Turn raw resource samples into plain, explainable findings.

Thresholds are deliberately simple and documented so a reviewer can argue with them. A finding is a
*behaviour observed in a sandbox*, not proof of malice: legitimate batch jobs also use CPU and memory.
"""
from __future__ import annotations

from typing import Any

CPU_BUSY = 80.0          # percent of one core
CPU_SUSTAINED_S = 4.0    # seconds above CPU_BUSY before we call it sustained


def _slope(points: list[tuple[float, float]]) -> float:
    n = len(points)
    if n < 3:
        return 0.0
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    den = sum((p[0] - mx) ** 2 for p in points)
    return sum((p[0] - mx) * (p[1] - my) for p in points) / den if den else 0.0


def _longest_busy_run(samples: list[dict[str, Any]]) -> tuple[float, float]:
    best = cur = 0.0
    best_avg = cur_sum = cur_n = 0
    for i, s in enumerate(samples):
        if s["cpu"] >= CPU_BUSY:
            span = s["t"] - (samples[i - 1]["t"] if i else 0)
            cur += span
            cur_sum += s["cpu"]
            cur_n += 1
            if cur > best:
                best, best_avg = cur, cur_sum / cur_n
        else:
            cur, cur_sum, cur_n = 0.0, 0.0, 0
    return best, best_avg


def detect(result: dict[str, Any], samples: list[dict[str, Any]], limits: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    mem_limit = float(limits.get("memory_mb", 512))
    if result.get("launch_error"):
        return [{"rule": "did_not_start", "severity": "low", "title": "The program could not be started",
                 "description": "The sandbox could not launch the program, so its behaviour is unknown.", "evidence": result["launch_error"], "metrics": {}}]
    stderr = (result.get("stderr_tail") or "")
    duration = float(result.get("duration_s") or (samples[-1]["t"] if samples else 0))

    # 1. CPU -----------------------------------------------------------------
    if samples:
        run_s, run_avg = _longest_busy_run(samples)
        peak_cpu = max(s["cpu"] for s in samples)
        if run_s >= CPU_SUSTAINED_S:
            findings.append({
                "rule": "cpu_sustained", "severity": "high" if run_avg >= 90 else "medium",
                "title": "Program keeps the processor busy",
                "description": "The program used most of a CPU core without pausing. A loop like this can slow a machine to a crawl or be used to waste (or steal) computing power.",
                "evidence": f"CPU stayed above {int(CPU_BUSY)}% for {run_s:.1f} of {duration:.1f} seconds (average {run_avg:.0f}%, peak {peak_cpu:.0f}%).",
                "metrics": {"busy_seconds": round(run_s, 1), "avg_cpu": round(run_avg, 1), "peak_cpu": round(peak_cpu, 1)}})

    # 2. Memory --------------------------------------------------------------
    if samples:
        rss = [(s["t"], s["rss_mb"]) for s in samples]
        peak = max(r for _, r in rss)
        growth = peak - rss[0][1]
        slope = _slope(rss)
        exhausted = ("MemoryError" in stderr or "Cannot allocate memory" in stderr or result.get("signal") == 9 and not result.get("timed_out") and peak >= 0.6 * mem_limit
                     or peak >= 0.9 * mem_limit)
        if exhausted:
            findings.append({
                "rule": "memory_exhaustion", "severity": "critical", "title": "Program tries to use all available memory",
                "description": "The program kept asking for memory until the sandbox stopped it. On a real machine this can freeze the computer or crash other programs.",
                "evidence": f"Memory rose to {peak:.0f} MB (limit {mem_limit:.0f} MB), growing about {slope:.0f} MB per second.",
                "metrics": {"peak_mb": round(peak, 1), "growth_mb": round(growth, 1), "slope_mb_s": round(slope, 1)}})
        elif growth >= 100 and slope >= 10:
            findings.append({
                "rule": "memory_growth", "severity": "high", "title": "Memory keeps growing while the program runs",
                "description": "Memory use climbed steadily and never levelled off. This is the pattern of a memory leak or a program that hoards data.",
                "evidence": f"Memory grew by {growth:.0f} MB (to {peak:.0f} MB), about {slope:.0f} MB per second.",
                "metrics": {"peak_mb": round(peak, 1), "growth_mb": round(growth, 1), "slope_mb_s": round(slope, 1)}})
        elif growth >= 50 and slope >= 4:
            findings.append({
                "rule": "memory_growth", "severity": "medium", "title": "Memory use grows noticeably",
                "description": "Memory use increased steadily during the run. It may be harmless, but long-running programs with this pattern eventually run out of memory.",
                "evidence": f"Memory grew by {growth:.0f} MB (to {peak:.0f} MB), about {slope:.1f} MB per second.",
                "metrics": {"peak_mb": round(peak, 1), "growth_mb": round(growth, 1), "slope_mb_s": round(slope, 1)}})

    # 3. Processes -------------------------------------------------------------
    peak_procs = int(result.get("peak_procs") or 0)
    if peak_procs >= 40 or "Resource temporarily unavailable" in stderr and peak_procs >= 10:
        findings.append({"rule": "process_explosion", "severity": "critical", "title": "Program starts a flood of new processes",
                         "description": "The program kept launching copies of itself or other programs. This is how a 'fork bomb' brings a computer down.",
                         "evidence": f"Up to {peak_procs} processes were running at once.", "metrics": {"peak_procs": peak_procs}})
    elif peak_procs >= 15:
        findings.append({"rule": "process_explosion", "severity": "medium", "title": "Program starts many processes",
                         "description": "The program ran many processes at the same time. That can be legitimate (parallel work) but is worth a look.",
                         "evidence": f"Up to {peak_procs} processes were running at once.", "metrics": {"peak_procs": peak_procs}})

    # 4. Lifecycle -------------------------------------------------------------
    if result.get("timed_out") and not any(f["rule"] == "cpu_sustained" for f in findings):
        findings.append({"rule": "did_not_finish", "severity": "low", "title": "Program was still running at the time limit",
                         "description": "The program had not finished when the sandbox's time limit was reached. It may be a server or a long job, or it may be stuck.",
                         "evidence": f"Stopped after {duration:.0f} seconds.", "metrics": {"seconds": round(duration, 1)}})
    code = result.get("exit_code")
    if code not in (None, 0) and not result.get("timed_out") and not any(f["rule"] in {"memory_exhaustion", "process_explosion"} for f in findings):
        findings.append({"rule": "crashed", "severity": "low", "title": "Program ended with an error",
                         "description": "The program stopped with an error, so its normal behaviour could not be fully observed.",
                         "evidence": (stderr.strip().splitlines() or [f"exit code {code}"])[-1][:200], "metrics": {"exit_code": code}})
    if int(result.get("stdout_bytes") or 0) > 1_000_000:
        findings.append({"rule": "output_flood", "severity": "low", "title": "Program prints a very large amount of text",
                         "description": "Huge output can fill disks and hide important log lines.",
                         "evidence": f"{int(result['stdout_bytes']) / 1e6:.1f} MB written to the console.", "metrics": {"stdout_bytes": result["stdout_bytes"]}})
    return findings
