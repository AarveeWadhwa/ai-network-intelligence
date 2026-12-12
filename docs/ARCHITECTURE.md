# Architecture and Workflow Diagrams

Diagrams are Mermaid and render natively on GitHub and in VS Code (Markdown Preview Mermaid extension).

## 1. System architecture

```mermaid
flowchart LR
    subgraph Dev["Developer / GitHub"]
        Code[Source code] --> CI
        subgraph CI["GitHub Actions"]
            SG[Semgrep SAST]
            GL[Gitleaks secrets]
            TV[Trivy fs + image]
            ZAP[OWASP ZAP DAST]
        end
    end
    CI -->|raw JSON artifacts| NORM[Normalizer\ncommon JSON schema]
    NORM --> GATE[Policy gate\nsecurity-policy.json]
    NORM --> AGENT

    subgraph AGENT["DevSecOps Agent service (FastAPI :8001)"]
        COR[Correlation] --> PRI[Prioritisation]
        PRI --> LLM[Reasoning engine\nGemini + knowledge-base fallback]
        LLM --> FIX[Fix generator\ndeterministic AST fixers / guarded LLM]
        FIX --> GIT[Git worktree + branch + PR]
        GIT --> VER[Re-scan verifier]
        MEM[(Action register\nSQLite)]
        APR[Human approval gate]
    end
    AGENT <--> MEM
    VER --> APR
    GIT -->|pull request| GH[(GitHub)]
    APR -->|approved + verified + merge enabled| GH

    subgraph PS2["Network monitoring backend (FastAPI :8000, unchanged)"]
        MON[Live metrics, anomaly detection] --> DB[(SQLite metrics)]
        DB --> RPT[Gemini PDF reports]
    end
    DB -->|read-only| INC[Incident correlator]
    AGENT --> INC
    UI[React dashboard] --> AGENT
    UI --> PS2
```

### 1b. Program sandbox and GitHub bridge

```mermaid
flowchart LR
    Sub[submissions/ folder or dashboard upload] --> Static[Static scan: Semgrep rules for loops, forks, growth]
    Sub --> Box
    subgraph Box["Docker sandbox: no network, read-only, non-root, cgroup limits"]
        H[Harness samples CPU, memory, processes every 0.25 s] --> D[Detectors: CPU saturation, memory growth or exhaustion, process flood]
    end
    Static --> F[Findings in the common JSON schema]
    D --> F
    F --> Gate[Policy gate fails the check] --> Dash[Programs page: verdict + CPU and memory charts]
    GH[GitHub Actions artifacts] -->|read-only pull| Dash
```

## 2. Agent workflow (one run)

```mermaid
sequenceDiagram
    autonumber
    participant CI as CI / Dashboard
    participant A as Agent orchestrator
    participant L as Gemini
    participant G as Git (isolated worktree)
    participant V as Verifier (scanners)
    participant H as Human reviewer
    CI->>A: start run (autonomy = observe | propose | remediate)
    A->>A: ingest + normalise scan results, apply policy gate
    A->>A: correlate duplicates, score priority (severity, exploitability, context)
    A->>L: top findings (untrusted data, no secrets) -> explain + plan
    L-->>A: remediations + ordered plan (validated against allow-lists)
    A->>A: consult memory: skip fixes that failed before, escalate
    A->>A: generate patches (AST fixers first, LLM only if needed, syntax-checked)
    alt autonomy = remediate
        A->>G: create worktree + branch agent/fix-<run>
        A->>G: apply patches, commit
        A->>V: re-run Semgrep / Gitleaks / Trivy on patched tree
        V-->>A: resolved / remaining / newly introduced
        alt verified or partial
            A->>G: push + open pull request (explanations, follow-ups)
            A->>H: request approval (status: pending)
            H-->>A: approve / reject (named human, never the agent)
            H->>G: merge (only if verified AND AGENT_ALLOW_MERGE=true)
        else failed
            A->>G: delete branch, record failure, escalate to human
        end
    end
    A->>A: write every step to the action register
```

## 3. Approval state machine

```mermaid
stateDiagram-v2
    [*] --> pending: agent verified a fix and requests approval
    pending --> approved: named human approves (verification must be "verified")
    pending --> rejected: named human rejects
    approved --> merged: merge requested, AGENT_ALLOW_MERGE=true, PR exists
    rejected --> [*]
    merged --> [*]
```

## 4. Autonomy levels

| Level | Reads scans | Explains | Writes patches | Branch / PR | Merge / deploy |
|---|---|---|---|---|---|
| `observe` | yes | yes | no | no | never |
| `propose` | yes | yes | in memory only (diff shown) | no | never |
| `remediate` | yes | yes | isolated worktree | yes (dry-run unless enabled) | **only after recorded human approval** |

## 5. Trust boundaries

* Scanner output and repository content are **untrusted**: they are fenced as data in prompts, and the model can only pick from finding ids and strategies the code allows.
* Secret values are never stored, logged, or sent to Gemini (masked at parse time).
* The agent edits only inside a throw-away `git worktree`; protected paths (`.github/`, `.env`, `security-policy.json`, `backend/data/`) can never be modified.
* State-changing API calls need `X-Agent-Token`; with no token configured they are disabled.
