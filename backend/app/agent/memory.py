"""Agent memory and action register (SQLite).

Records every run, every action the agent took, every fix it proposed and the outcome, plus
approval decisions. The orchestrator consults it so the agent does not repeat fixes that
already failed verification and escalates to a human instead.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from app.agent.models import ApprovalRecord, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
    autonomy TEXT, trigger_source TEXT, commit_sha TEXT, summary_json TEXT);
CREATE TABLE IF NOT EXISTS analysis (run_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings_seen (
    fingerprint TEXT PRIMARY KEY, first_seen_run TEXT, last_seen_run TEXT, times_seen INTEGER DEFAULT 1,
    status TEXT DEFAULT 'open', title TEXT, severity TEXT, file TEXT);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, ts TEXT NOT NULL, actor TEXT NOT NULL,
    action TEXT NOT NULL, target TEXT, outcome TEXT, detail_json TEXT);
CREATE TABLE IF NOT EXISTS fixes (
    proposal_id TEXT, run_id TEXT, finding_ids_json TEXT, fingerprints_json TEXT, file TEXT, strategy TEXT,
    description TEXT, diff TEXT, branch TEXT, pr_url TEXT, status TEXT, verification_json TEXT, created_at TEXT,
    PRIMARY KEY (proposal_id, run_id));
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY, run_id TEXT, kind TEXT, status TEXT, requested_at TEXT, decided_at TEXT,
    approver TEXT, comment TEXT, pr_url TEXT, branch TEXT, verification_status TEXT);
CREATE INDEX IF NOT EXISTS idx_actions_run ON actions(run_id);
"""


class AgentMemory:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "agent_memory.db"
        self._lock = threading.Lock()
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        with self._lock:
            conn = sqlite3.connect(self.db_path, timeout=30)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------- runs
    def start_run(self, run_id: str, autonomy: str, trigger: str, commit: str | None) -> None:
        with self._conn() as c:
            c.execute("INSERT INTO runs(run_id, started_at, status, autonomy, trigger_source, commit_sha) VALUES (?,?,?,?,?,?)",
                      (run_id, utc_now(), "running", autonomy, trigger, commit))

    def finish_run(self, run_id: str, status: str, summary: dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute("UPDATE runs SET finished_at=?, status=?, summary_json=? WHERE run_id=?",
                      (utc_now(), status, json.dumps(summary, default=str), run_id))

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)).fetchall()
        return [self._run_row(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        return self._run_row(row) if row else None

    @staticmethod
    def _run_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["summary"] = json.loads(d.pop("summary_json") or "{}")
        return d

    # --------------------------------------------------------- analysis
    def save_analysis(self, run_id: str, payload: dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO analysis(run_id, created_at, payload_json) VALUES (?,?,?)",
                      (run_id, utc_now(), json.dumps(payload, default=str)))

    def latest_analysis(self, run_id: str | None = None) -> dict[str, Any] | None:
        with self._conn() as c:
            if run_id:
                row = c.execute("SELECT payload_json FROM analysis WHERE run_id=?", (run_id,)).fetchone()
            else:
                row = c.execute("SELECT payload_json FROM analysis ORDER BY created_at DESC LIMIT 1").fetchone()
        return json.loads(row["payload_json"]) if row else None

    def run_trends(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT run_id, created_at, payload_json FROM analysis ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            p = json.loads(r["payload_json"])
            summary = (p.get("report") or {}).get("summary", {})
            out.append({"run_id": r["run_id"], "at": r["created_at"], "autonomy": p.get("autonomy"), "total": summary.get("total", 0),
                        **{k: v for k, v in (summary.get("by_severity") or {}).items()},
                        "resolved": len((p.get("verification") or {}).get("resolved", []))})
        return list(reversed(out))

    # ----------------------------------------------------------- actions
    def record_action(self, run_id: str | None, action: str, target: str = "", outcome: str = "ok",
                      detail: dict[str, Any] | None = None, actor: str = "agent") -> None:
        with self._conn() as c:
            c.execute("INSERT INTO actions(run_id, ts, actor, action, target, outcome, detail_json) VALUES (?,?,?,?,?,?,?)",
                      (run_id, utc_now(), actor, action, target, outcome, json.dumps(detail or {}, default=str)))

    def list_actions(self, run_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            if run_id:
                rows = c.execute("SELECT * FROM actions WHERE run_id=? ORDER BY id ASC LIMIT ?", (run_id, limit)).fetchall()
            else:
                rows = c.execute("SELECT * FROM actions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json") or "{}")
            out.append(d)
        return out

    # ------------------------------------------------------ findings seen
    def record_findings_seen(self, run_id: str, findings: list[Any]) -> None:
        with self._conn() as c:
            for f in findings:
                c.execute("""INSERT INTO findings_seen(fingerprint, first_seen_run, last_seen_run, times_seen, title, severity, file)
                             VALUES (?,?,?,1,?,?,?)
                             ON CONFLICT(fingerprint) DO UPDATE SET last_seen_run=excluded.last_seen_run,
                             times_seen=times_seen+1, status='open'""",
                          (f.fingerprint, run_id, run_id, f.title, f.severity.value, f.file))

    def mark_resolved(self, fingerprints: list[str]) -> None:
        with self._conn() as c:
            c.executemany("UPDATE findings_seen SET status='resolved' WHERE fingerprint=?", [(fp,) for fp in fingerprints])

    # --------------------------------------------------------------- fixes
    def save_fix(self, run_id: str, proposal: Any, fingerprints: list[str], status: str = "proposed",
                 branch: str | None = None) -> None:
        with self._conn() as c:
            c.execute("""INSERT OR REPLACE INTO fixes(proposal_id, run_id, finding_ids_json, fingerprints_json, file, strategy,
                         description, diff, branch, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                      (proposal.proposal_id, run_id, json.dumps(proposal.finding_ids), json.dumps(fingerprints), proposal.file,
                       proposal.strategy, proposal.description, proposal.diff, branch, status, utc_now()))

    def update_fix(self, run_id: str, proposal_id: str, **fields: Any) -> None:
        allowed = {"status", "branch", "pr_url", "verification_json"}
        cols = {k: (json.dumps(v, default=str) if k == "verification_json" and not isinstance(v, str) else v)
                for k, v in fields.items() if k in allowed}
        if not cols:
            return
        sets = ", ".join(f"{k}=?" for k in cols)
        with self._conn() as c:
            c.execute(f"UPDATE fixes SET {sets} WHERE run_id=? AND proposal_id=?", (*cols.values(), run_id, proposal_id))

    def list_fixes(self, run_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            if run_id:
                rows = c.execute("SELECT * FROM fixes WHERE run_id=? ORDER BY created_at DESC LIMIT ?", (run_id, limit)).fetchall()
            else:
                rows = c.execute("SELECT * FROM fixes ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["finding_ids"] = json.loads(d.pop("finding_ids_json") or "[]")
            d["fingerprints"] = json.loads(d.pop("fingerprints_json") or "[]")
            d["verification"] = json.loads(d.pop("verification_json") or "null") if d.get("verification_json") else None
            d.pop("verification_json", None)
            out.append(d)
        return out

    def failed_attempts(self, fingerprint: str) -> int:
        """How many earlier fixes touching this fingerprint failed verification or were reverted."""
        with self._conn() as c:
            rows = c.execute("SELECT fingerprints_json FROM fixes WHERE status IN ('failed','reverted')").fetchall()
        return sum(1 for r in rows if fingerprint in json.loads(r["fingerprints_json"] or "[]"))

    # ----------------------------------------------------------- approvals
    def save_approval(self, rec: ApprovalRecord) -> None:
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (rec.approval_id, rec.run_id, rec.kind, rec.status, rec.requested_at, rec.decided_at, rec.approver,
                       rec.comment, rec.pr_url, rec.branch, rec.verification_status))

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
        return ApprovalRecord(**dict(row)) if row else None

    def list_approvals(self, limit: int = 100) -> list[ApprovalRecord]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM approvals ORDER BY requested_at DESC LIMIT ?", (limit,)).fetchall()
        return [ApprovalRecord(**dict(r)) for r in rows]
