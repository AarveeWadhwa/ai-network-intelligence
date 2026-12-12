"""Command line interface used by CI and for local runs.

    python -m app.agent.cli normalize --raw-dir scan-results --out security-report.json
    python -m app.agent.cli gate --report security-report.json [--no-strict]
    python -m app.agent.cli run --autonomy propose --scan-dir scan-results --output agent-report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.agent.config import get_settings
from app.agent.models import RunOptions, ScanReport
from app.agent.normalizer import normalize_directory
from app.agent.thresholds import evaluate_policy, load_policy


def _write(path: str | None, data: dict) -> None:
    text = json.dumps(data, indent=2, default=str)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        print(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent")
    sub = parser.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("normalize", help="convert raw scanner outputs into the common JSON report")
    n.add_argument("--raw-dir", required=True)
    n.add_argument("--out", default="security-report.json")
    n.add_argument("--repo-root", default=None)

    g = sub.add_parser("gate", help="apply security-policy.json; exit 1 when the gate fails")
    g.add_argument("--report", required=True)
    g.add_argument("--policy", default=None)
    g.add_argument("--no-strict", action="store_true", help="do not fail when a required scanner is missing")
    g.add_argument("--out", default=None)

    b = sub.add_parser("analyze-program", help="run submitted programs in the sandbox and report resource behaviour")
    b.add_argument("--path", required=True, help="a program folder, or a folder containing one folder per program")
    b.add_argument("--backend", choices=["auto", "docker", "local"], default="auto")
    b.add_argument("--timeout", type=int, default=20)
    b.add_argument("--memory-mb", type=int, default=512)
    b.add_argument("--out", default="behavior-report.json")

    r = sub.add_parser("run", help="run the autonomous agent")
    r.add_argument("--autonomy", choices=["observe", "propose", "remediate"], default="propose")
    r.add_argument("--scan-dir", default=None)
    r.add_argument("--run-scanners", action="store_true")
    r.add_argument("--no-pr", action="store_true")
    r.add_argument("--run-tests", action="store_true")
    r.add_argument("--output", default=None)

    args = parser.parse_args(argv)
    settings = get_settings()

    if args.cmd == "normalize":
        root = Path(args.repo_root or settings.repo_root)
        report = normalize_directory(Path(args.raw_dir), root)
        _write(args.out, report.model_dump(mode="json"))
        print(f"normalised {len(report.findings)} finding(s): {report.summary.get('by_severity')}", file=sys.stderr)
        return 0

    if args.cmd == "gate":
        report = ScanReport(**json.loads(Path(args.report).read_text(encoding="utf-8")))
        result = evaluate_policy(report, load_policy(Path(args.policy) if args.policy else settings.policy_path),
                                 strict_tools=not args.no_strict)
        _write(args.out, result)
        for v in result["violations"]:
            print(f"POLICY VIOLATION: {v['message']}", file=sys.stderr)
        print("security gate: " + ("PASSED" if result["passed"] else "FAILED"), file=sys.stderr)
        return 0 if result["passed"] else 1

    if args.cmd == "analyze-program":
        from app.agent.behavior.report import analyze_directory
        from app.agent.behavior.sandbox import Limits, SandboxUnavailable
        try:
            report = analyze_directory(Path(args.path), Limits(timeout_s=args.timeout, memory_mb=args.memory_mb), args.backend)
        except SandboxUnavailable as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
        _write(args.out, report)
        for prog in report["programs"]:
            worst = ", ".join(f"{f['severity']}:{f['rule']}" for f in prog["findings"]) or "no problems seen"
            print(f"{prog['name']}: {worst}", file=sys.stderr)
        print(f"analysed {len(report['programs'])} program(s) with the {report['backend']} backend", file=sys.stderr)
        return 0

    from app.agent.orchestrator import AgentOrchestrator
    payload = AgentOrchestrator(settings).run(RunOptions(autonomy=args.autonomy, scan_dir=args.scan_dir, run_scanners=args.run_scanners,
                                                         create_pr=not args.no_pr, run_tests=args.run_tests, trigger="cli"))
    slim = {k: payload[k] for k in ("run_id", "autonomy", "engine", "summary", "policy", "metrics", "plan", "human_actions", "verification", "pull_request", "approval") if k in payload}
    slim["proposals"] = payload.get("proposals", [])
    _write(args.output, slim)
    print(f"agent run {payload['run_id']}: {payload['metrics']['total_findings']} findings, {len(payload['proposals'])} proposed fix(es), "
          f"{len(payload['human_actions'])} needing a human", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
