"""Human-in-the-loop approval gate for merging or deploying agent-made changes.

Rules enforced in code (not just policy documents):
* The agent can *request* approval but never grant it; approver identities that look like the agent are rejected.
* A merge is allowed only when the approval is ``approved``, verification status is ``verified`` and the
  operator explicitly enabled merging (AGENT_ALLOW_MERGE=true).
* Every decision is written to the action register for audit.
"""
from __future__ import annotations

import uuid

from app.agent.config import AgentSettings
from app.agent.memory import AgentMemory
from app.agent.models import ApprovalRecord, utc_now

AGENT_IDENTITIES = {"agent", "ai", "bot", "ai-agent", "devsecops-agent", "system", "gemini", "claude"}


class ApprovalError(Exception):
    pass


class ApprovalGate:
    def __init__(self, memory: AgentMemory, settings: AgentSettings):
        self.memory = memory
        self.settings = settings

    def request(self, run_id: str, kind: str, pr_url: str | None, branch: str | None, verification_status: str | None) -> ApprovalRecord:
        if kind not in {"merge", "deploy"}:
            raise ApprovalError("kind must be 'merge' or 'deploy'")
        rec = ApprovalRecord(approval_id="APR-" + uuid.uuid4().hex[:8], run_id=run_id, kind=kind, pr_url=pr_url,
                             branch=branch, verification_status=verification_status)
        self.memory.save_approval(rec)
        self.memory.record_action(run_id, "approval_requested", rec.approval_id, "pending",
                                  {"kind": kind, "branch": branch, "pr_url": pr_url, "verification": verification_status})
        return rec

    def decide(self, approval_id: str, decision: str, approver: str, comment: str | None = None) -> ApprovalRecord:
        rec = self.memory.get_approval(approval_id)
        if rec is None:
            raise ApprovalError("approval not found")
        if rec.status != "pending":
            raise ApprovalError(f"approval already {rec.status}")
        if decision not in {"approve", "reject"}:
            raise ApprovalError("decision must be 'approve' or 'reject'")
        who = (approver or "").strip()
        if not who or who.lower() in AGENT_IDENTITIES:
            raise ApprovalError("a named human approver is required; the agent cannot approve its own work")
        if decision == "approve" and rec.verification_status != "verified":
            raise ApprovalError(f"cannot approve: verification status is '{rec.verification_status}', expected 'verified'")
        rec.status = "approved" if decision == "approve" else "rejected"
        rec.approver, rec.comment, rec.decided_at = who, (comment or "")[:500], utc_now()
        self.memory.save_approval(rec)
        self.memory.record_action(rec.run_id, f"approval_{rec.status}", approval_id, rec.status,
                                  {"approver": who, "comment": rec.comment}, actor=who)
        return rec

    def assert_can_merge(self, approval_id: str) -> ApprovalRecord:
        rec = self.memory.get_approval(approval_id)
        if rec is None:
            raise ApprovalError("approval not found")
        if rec.kind != "merge":
            raise ApprovalError("this approval is not a merge approval")
        if rec.status != "approved":
            raise ApprovalError(f"approval is '{rec.status}', not 'approved'")
        if rec.verification_status != "verified":
            raise ApprovalError("changes were not verified by a clean re-scan")
        if not self.settings.merge_enabled:
            raise ApprovalError("merging is disabled; set AGENT_ALLOW_MERGE=true to allow merges after human approval")
        return rec

    def mark_merged(self, rec: ApprovalRecord) -> None:
        rec.status = "merged"
        self.memory.save_approval(rec)
        self.memory.record_action(rec.run_id, "pull_request_merged", rec.pr_url or "", "merged", {"approver": rec.approver})
