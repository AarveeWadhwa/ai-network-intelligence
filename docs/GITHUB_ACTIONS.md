# Connecting GitHub Actions to the dashboard

## How the pieces fit

```mermaid
flowchart LR
    Dev[Developer pushes code or opens a pull request] --> GHA
    subgraph GHA["GitHub Actions: AI DevSecOps Agent Pipeline"]
        S[Scan: Semgrep, Gitleaks, Trivy] --> G[Security gate]
        P[Program sandbox: runs submissions/ in Docker] --> G2[Behavior gate]
        C[Container scan]
        Z[OWASP ZAP live test]
        A[AI analysis, read-only]
    end
    GHA -->|artifacts: raw-scanner-results, behavior-results| Art[(GitHub artifacts)]
    Dash[Dashboard on your computer] -->|read-only token, pulls the latest results| Art
    Dash --> Agent[Agent explains, prioritises, drafts fixes]
    G -->|fails the check| PR[Blocks the merge when branch protection requires it]
```

GitHub cannot call a program running on your laptop, so the dashboard **pulls** the results (with a read-only token). Nothing on
your computer is exposed to the internet.

## One-time setup

1. **Push the project to GitHub.** The workflows in `.github/workflows/` start by themselves:
   `devsecops.yml` (your original pipeline, unchanged), `agent-security.yml` (scans, gate, AI analysis, container, DAST, program
   sandbox) and `release.yml` (builds the downloadable package when you push a version tag).
2. **Optional AI explanations in CI:** repository Settings, Secrets and variables, Actions, add the secret `GEMINI_API_KEY`
   (and optionally the variable `GEMINI_MODEL`). Pull requests from forks never receive secrets; the agent then uses its built-in guidance.
3. **Make the checks mandatory** (this is what companies do): Settings, Branches, add a rule for `main`:
   require a pull request, require 1 approval, and require these status checks: `Tests`, `Scan, Normalize and Gate`,
   `Program Behavior Sandbox`, `Container Image Scan`. A failing scan now blocks the merge. Also enable
   _Settings, Code security_: secret scanning with push protection, and Dependabot alerts (`.github/dependabot.yml` is included).
4. **Let the dashboard read the results.** Create a _fine-grained personal access token_, repository access: **only this
   repository**, permission: **Actions: Read-only** (nothing else). Add to `backend/.env`:
   ```
   GITHUB_TOKEN=your-token
   GITHUB_REPOSITORY=your-account/your-repo
   ```
   Restart the assistant. Do not add write permissions unless you also want the agent to open pull requests
   (then add Contents and Pull requests: read/write and `AGENT_PUSH_ENABLED=true`).

## Everyday use

1. Push a commit or open a pull request. GitHub runs the pipeline (about 3 to 6 minutes).
2. Open the dashboard, **GitHub** page. You see each run, whether it passed, and the pipeline stages with their steps.
3. Press **Analyse the latest check**. The dashboard downloads the scan results and the program-behaviour results,
   explains every problem in plain words, ranks them, and drafts fixes. Programs show up on the **Programs** page with their CPU
   and memory charts.

## Submitting a program through GitHub

Put the program in `submissions/<name>/main.py` and push. The `Program Behavior Sandbox` job runs it in a Docker container
with **no network, a read-only filesystem, no Linux capabilities, a non-root user, and hard memory / CPU / process limits**,
samples CPU and memory four times a second for up to 20 seconds, and fails the check if it behaves like a CPU hog, a memory bomb or a fork bomb.
Try it with `examples/programs/cpu_hog` copied into `submissions/`.

Safety notes: use the `pull_request` trigger (as the workflow does), never `pull_request_target`, for untrusted code; the job has a
read-only token and no secrets. Hosted runners are throw-away machines.

## Troubleshooting

| What you see                                                      | Cause and fix                                                                          |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| "GitHub is not connected"                                         | `GITHUB_TOKEN` or `GITHUB_REPOSITORY` missing in `backend/.env`; restart the assistant |
| "token is invalid or expired"                                     | Create a new token; fine-grained tokens expire                                         |
| "not allowed to read Actions"                                     | The token needs Actions: Read-only on this repository                                  |
| "could not find the repository or workflow"                       | Repository name is wrong, or `agent-security.yml` is not on GitHub yet                 |
| "no scan results to import"                                       | The run's artifacts expired (90 days) or the scan step failed before uploading         |
| Program Behavior Sandbox shows "nothing to analyse"               | `submissions/` has no program folders                                                  |
| Gate fails with "Required scanner did not produce a valid result" | A scan step crashed; open the stage on the GitHub page and read the failing step       |
