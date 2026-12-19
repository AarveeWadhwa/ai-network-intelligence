"""Common structured data model shared by every component of the agent.

Every scanner (Semgrep, Gitleaks, Trivy, OWASP ZAP) is converted into
``Finding`` objects so the rest of the pipeline is tool-agnostic.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]

    @classmethod
    def parse(cls, value: str | None) -> "Severity":
        v = (value or "").strip().lower()
        mapping = {
            "critical": cls.CRITICAL, "high": cls.HIGH, "error": cls.HIGH,
            "medium": cls.MEDIUM, "moderate": cls.MEDIUM, "warning": cls.MEDIUM,
            "low": cls.LOW, "info": cls.INFO, "informational": cls.INFO, "unknown": cls.LOW,
        }
        return mapping.get(v, cls.LOW)


class Category(str, Enum):
    SAST = "sast"
    SECRET = "secret"
    DEPENDENCY = "dependency"
    CONTAINER = "container"
    IAC = "iac"
    DAST = "dast"
    BEHAVIOR = "behavior"


class Finding(BaseModel):
    id: str                                   # stable, human-readable id (e.g. SG-1a2b3c4d)
    fingerprint: str                          # line-number independent identity, used for verification
    tool: str
    category: Category
    rule_id: str
    title: str
    description: str = ""
    severity: Severity
    confidence: str = "medium"                # high | medium | low
    file: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    snippet: str | None = None                # never contains secret values
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)
    cvss: float | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    references: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolRun(BaseModel):
    tool: str
    status: str                               # ok | unavailable | error | not_run
    version: str | None = None
    finding_count: int = 0
    detail: str | None = None


class ScanReport(BaseModel):
    schema_version: str = SCHEMA_VERSION
    generated_at: str = Field(default_factory=utc_now)
    commit: str | None = None
    target: str | None = None
    tools: list[ToolRun] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)

    def compute_summary(self) -> None:
        by_sev = {s.value: 0 for s in Severity}
        by_tool: dict[str, int] = {}
        by_cat: dict[str, int] = {}
        for f in self.findings:
            by_sev[f.severity.value] += 1
            by_tool[f.tool] = by_tool.get(f.tool, 0) + 1
            by_cat[f.category.value] = by_cat.get(f.category.value, 0) + 1
        self.summary = {"total": len(self.findings), "by_severity": by_sev,
                        "by_tool": by_tool, "by_category": by_cat}


class FindingGroup(BaseModel):
    group_id: str
    kind: str                                 # duplicate | same_location | same_rule | same_cve | same_package
    title: str
    finding_ids: list[str]
    severity: Severity
    rationale: str


class PriorityScore(BaseModel):
    finding_id: str
    score: float
    priority: str                             # P0 (fix now) .. P3 (backlog)
    factors: list[str]


class Remediation(BaseModel):
    finding_id: str
    explanation: str
    risk: str
    recommendation: str
    fix_strategy: str                         # auto | assisted | manual
    source: str                               # gemini | knowledge_base
    confidence: str = "medium"


class FixProposal(BaseModel):
    proposal_id: str
    finding_ids: list[str]
    file: str
    strategy: str                             # deterministic | llm
    description: str
    diff: str
    changed_lines: int
    requires_review: bool = True
    manual_followups: list[str] = Field(default_factory=list)
    # Not serialised to the API: the full patched text used when applying.
    patched_text: str = Field(default="", exclude=True)
    original_text: str = Field(default="", exclude=True)


class VerificationResult(BaseModel):
    status: str                               # verified | partial | failed | skipped
    resolved: list[str] = Field(default_factory=list)       # fingerprints
    remaining: list[str] = Field(default_factory=list)
    introduced: list[str] = Field(default_factory=list)
    targeted: int = 0
    remediation_success_rate: float | None = None
    tests: dict[str, Any] = Field(default_factory=dict)
    detail: str = ""


class ApprovalRecord(BaseModel):
    approval_id: str
    run_id: str
    kind: str                                 # merge | deploy
    status: str = "pending"                   # pending | approved | rejected | merged | expired
    requested_at: str = Field(default_factory=utc_now)
    decided_at: str | None = None
    approver: str | None = None
    comment: str | None = None
    pr_url: str | None = None
    branch: str | None = None
    verification_status: str | None = None


class RunOptions(BaseModel):
    autonomy: str = "propose"                 # observe | propose | remediate
    scan_dir: str | None = None               # directory with raw tool outputs
    run_scanners: bool = False
    create_pr: bool = True
    run_tests: bool = False
    max_fixes: int = 50
    trigger: str = "api"
    ci: dict | None = None                    # set only by the server when results come from GitHub Actions
    source_root: str | None = None             # server-selected exact source snapshot for a GitHub check
