# User Guide

## What was added (nothing existing was modified)

`backend/app/main.py`, `routes.py`, `services/*`, the six existing tests and `.github/workflows/devsecops.yml` are **unchanged**.
New code lives in `backend/app/agent/`, `frontend/`, `evaluation/`, `docs/`, plus root files (`Dockerfile`, `docker-compose.yml`,
`security-policy.json`, `.gitleaks.toml`, `.semgrepignore`) and one new workflow `.github/workflows/agent-security.yml`.

## Roadmap traceability

| Roadmap item | Where it is implemented |
|---|---|
| **P1** Save scanner results as artifacts | `agent-security.yml` -> `raw-scanner-results`, `security-report-normalized`, `ai-agent-report`, `container-scan-results`, `dast-zap-results` |
| **P1** Common structured JSON | `agent/models.py` (`ScanReport`, `Finding`), `agent/scanners/parsers.py`, `agent/normalizer.py` |
| **P1** Severity + vulnerability metadata | `Finding`: severity, confidence, CWE, OWASP, CVE, CVSS, package/fixed version, references |
| **P1** Failure thresholds | `security-policy.json`, `agent/thresholds.py`, CLI `gate` (exit 1) |
| **P2** Agent service in FastAPI | `agent/main.py`, `agent/api.py` (port 8001) |
| **P2** Gemini reasoning engine | `agent/llm.py`, `agent/reasoning.py` |
| **P2** Scanner tool integrations | `agent/scanners/runner.py` (Semgrep, Gitleaks, Trivy fs/image), `parsers.py` (+ ZAP) |
| **P2** Read, correlate, prioritise | `normalizer.py`, `correlation.py`, `prioritizer.py` |
| **P2** Remediation recommendations | `reasoning.py` (Gemini + knowledge base) |
| **P3** Proposed code fixes | `agent/fixer.py` (8 AST/regex fixers + guarded LLM path) |
| **P3** Branch + PR with explanations | `agent/git_ops.py`, `agent/pr_body.py` |
| **P3** Re-scan + verify | `agent/verifier.py` |
| **P3** Human approval | `agent/approval.py` + `/api/approvals/*` |
| **P3** Memory / action register | `agent/memory.py` (SQLite) |
| **P4** Docker | `Dockerfile`, `docker-compose.yml`, `docker/nettop-shim.sh` |
| **P4** Trivy image scan | `agent-security.yml` job `container-scan` |
| **P4** OWASP ZAP | `agent-security.yml` job `dast`, parser `parse_zap` |
| **P4** Runtime monitoring + incidents | `agent/runtime/correlator.py`, `/api/runtime/incidents` |
| **P5** React dashboard | `frontend/` (Home, Problems, Fixes, History, Network, Live alerts) |
| **P6** Vulnerable samples, metrics | `evaluation/vulnerable_samples/`, `evaluation/evaluate.py`, `docs/EVALUATION.md` |
| **P6** Diagrams, docs | `docs/ARCHITECTURE.md`, this guide |
| **P7** GitHub Actions bridge, pipeline board | `agent/github_ci.py`, dashboard GitHub page, `docs/GITHUB_ACTIONS.md` |
| **P7** Program behaviour analysis | `agent/behavior/` (sandbox, detectors), `submissions/`, `examples/programs/`, Programs page |
| **P7** One-download package for the industry | `scripts/run_local.py`, `.github/workflows/release.yml`, `docs/DISTRIBUTION.md` |

## Setup

```bash
# 1. Backend dependencies (agent adds none beyond the existing requirements)
cd backend && pip install -r requirements.txt
cp .env.example .env            # add GEMINI_API_KEY and a long random AGENT_API_TOKEN

# 2. Install the scanners the agent drives (macOS shown)
pip install semgrep && brew install gitleaks trivy

# 3. Start both services
uvicorn app.main:app --port 8000            # existing network-monitoring API (unchanged)
uvicorn app.agent.main:app --port 8001      # new agent service

# 4. Dashboard
cd ../frontend && npm install && npm run dev   # http://localhost:5173
```

Or: `docker compose up --build` (see the note on per-application metrics below).

### Run the agent from the command line

```bash
cd backend
python -m app.agent.cli run --autonomy observe  --run-scanners          # read-only analysis
python -m app.agent.cli run --autonomy propose  --run-scanners          # + proposed diffs
python -m app.agent.cli run --autonomy remediate --run-scanners --no-pr # + branch, re-scan, verify (dry-run PR)
python -m app.agent.cli gate --report ../scan-results/security-report.json   # CI gate
```

### Turning on real pull requests (off by default)

Set `AGENT_PUSH_ENABLED=true`, `GITHUB_TOKEN` (fine-grained token, **one repository**, Contents + Pull requests: read/write) and
`GITHUB_REPOSITORY=owner/repo`. Add a **branch-protection rule on `main` requiring a human review**: that is the real enforcement
layer; the agent's own approval gate is defence in depth. PRs opened with `GITHUB_TOKEN` do not trigger other workflows, so the
agent verifies by re-scanning itself; use a GitHub App or PAT if you also want CI to run on agent PRs.

## Using the dashboard (no experience needed)

Open http://localhost:5173. The Home page always tells you where things stand in one sentence and shows a single button for the
next step, so a first-time user only has to follow it:

1. **Check my project**: scans and explains every problem in plain words. Changes nothing.
2. **Suggest fixes**: writes a fix for each problem it can handle. Still changes nothing.
3. **Test on a safe copy**: applies the fixes to a separate branch, re-scans to prove they work, and prepares the review.
4. **Fixes page**: read what changed, enter your name, and approve or decline. The assistant cannot approve for you.

Other pages: **Dashboard** (charts and trend over time), **Programs** (test a program in a sealed sandbox and see its CPU and memory), **GitHub** (pipeline stages and results from your automatic checks), **Problems** (every issue, click one for a plain-language explanation), **History** (everything the assistant did,
in order), **Network** (live connection stats and the PDF report), **Live alerts** (unusual network activity matched to code problems).
Put your access key (`AGENT_API_TOKEN`) under **Settings**; it is kept only for the current browser tab.

## Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `GEMINI_API_KEY`, `GEMINI_MODEL` | existing | reasoning engine; without a key the agent uses its knowledge base |
| `AGENT_API_TOKEN` | unset | **required** to enable run/approve/merge endpoints |
| `AGENT_PUSH_ENABLED`, `GITHUB_TOKEN`, `GITHUB_REPOSITORY` | off | push branch + open PR |
| `AGENT_ALLOW_MERGE` | `false` | allow merge after human approval |
| `AGENT_MAX_FILES`, `AGENT_MAX_CHANGED_LINES`, `AGENT_MAX_FIX_ATTEMPTS` | 10, 200, 2 | guard-rails |
| `AGENT_TEST_COMMAND` | `python -m pytest backend ...` | regression tests run during verification (`--run-tests`) |

## What the agent will and will not fix

* **Scope:** findings in `ignore_paths` of `security-policy.json` (intentionally vulnerable fixtures, tests) and in files git ignores
  (such as your local `.env`) are left out and counted on the Home page. Remove a path from `ignore_paths` to include it.
* **Fixed automatically** (reviewed by you before merging): SQL injection, shell/command injection, unsafe YAML/eval, weak hashes,
  disabled TLS checks, debug mode, hard-coded secrets in Python code, and vulnerable dependencies in `requirements*.txt` and npm
  (`package.json` edits, plus an `overrides` entry for indirect dependencies; the lock file is refreshed on the safe copy).
* **Needs a person:** unsafe pickle use, Dockerfile root user / missing health check, dependencies installed by another package with
  no published patch, and anything the assistant cannot change safely. Every one is listed with a plain-language reason under Problems.
* **Safe copy:** built from your last commit. Uncommitted or never-committed files that need a fix are still included, and the agent
  tells you which ones, so you are never surprised by what is in the pull request.

## Known limitations (be upfront about these in your report)

* **Trivy was not executed in my sandbox** (its vulnerability DB is unreachable there). Trivy parsing is unit-tested against
  schema-accurate fixtures, and the CI workflow runs the real tool, but run it once on your machine and check the output.
* **The GitHub workflow and Docker images were not run on GitHub / Docker** (no access here). YAML and every shell script were
  syntax-checked; expect to iterate once on the first real run.
* **Container mode:** the existing process monitor needs macOS `nettop`. The image ships a harmless shim so the service starts;
  system-level metrics, anomalies, reports and the agent work, but per-application attribution is empty in Linux containers.
* **Gemini** was not callable from my sandbox. The Gemini code path is covered by logic tests (validation, fallback) but you should
  run the agent once with your key and review the output.
* Dependency fixes only edit `==` pins in `requirements*.txt`; transitive or range-pinned packages are escalated to a human.
* Deploy approvals are recorded and audited, but this repo has no deploy step to gate. Your CD system should require the approval.
