# AI Network Intelligence Platform

AI Network Intelligence is a locally run dashboard for monitoring network activity and reviewing security findings. It combines a network monitor, a DevSecOps assistant, and a web dashboard. The monitor records system and per-application network measurements, while the assistant can analyze scans and suggest changes for human review.

> **Privacy and where measurements come from:** For measurements of your own computer, run the application locally. A copy hosted on a remote server can only monitor that server. Docker on macOS and Windows runs inside a virtual machine, so it cannot provide the same host-level or per-application measurements as a native local run.

## Features

- Live network metrics, historical trends, anomaly indicators, and downloadable PDF reports.
- Security scan normalization, prioritization, explanations, and remediation suggestions.
- Optional isolated fix proposals, verification, and GitHub pull requests. A human must review and approve changes.
- A browser dashboard for network activity, findings, action history, program behavior analysis, and GitHub workflow results.

Anomaly alerts are signals for investigation, not proof of malicious activity. Read [Security and limitations](#security-and-limitations) before using the assistant on important repositories.

## Submission materials

- [Project report](AI-Powered%20Network%20Intelligence%20and%20Autonomous%20DevSecOps%20Platform%20Project%20Report.pdf) — project overview and implementation details.
- [Project demonstration video](AI_Network_Intelligence_Video_compressed-2.mp4) — walkthrough of the application.
- [Example generated network report](network-report-2026-12-16-2.pdf) — sample PDF produced by the dashboard.

## Quick start: run on your computer

### Requirements

- Python 3.10 or newer.
- Node.js and npm, needed to build the dashboard.
- macOS is recommended for native per-application network measurements. Other platforms may provide different levels of process-level data.

### Install and start

From the repository root:

1. Install the backend dependencies:

   ```bash
   python -m pip install -r backend/requirements.txt
   ```

2. Build the dashboard:

   ```bash
   cd frontend
   npm install
   npm run build
   cd ..
   ```

3. Start the services:

   ```bash
   python scripts/run_local.py
   ```

4. Open [http://127.0.0.1:8001](http://127.0.0.1:8001). The launcher opens the browser automatically when possible. Press **Ctrl+C** in the terminal to stop the services.

The monitor and assistant bind to localhost, so they are not exposed as a public service. The monitor API documentation is available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs); the assistant API documentation is at [http://127.0.0.1:8001/docs](http://127.0.0.1:8001/docs).

## Configure optional integrations

Copy the example environment file before configuring optional keys:

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env` as needed. Never commit this file or share its secrets.

| Setting                                | Required?            | What it enables                                                                                                                             |
| -------------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `GEMINI_API_KEY`                       | No                   | AI-assisted explanations and reasoning. Without it, the application uses built-in guidance or local fallback analysis where supported.      |
| `AGENT_API_TOKEN`                      | No for read-only use | State-changing assistant actions, such as running remediation workflows and recording approvals. Use a long, unique random value.           |
| `GITHUB_TOKEN` and `GITHUB_REPOSITORY` | No                   | Reading GitHub Actions results; write access and `AGENT_PUSH_ENABLED=true` are additionally needed to push branches and open pull requests. |
| `OPENAI_API_KEY`                       | No                   | Optional OpenAI interpretation for network PDF reports. Reports still work without it and label the local fallback clearly.                 |

Restart the application after changing environment settings. Review [docs/GITHUB_ACTIONS.md](docs/GITHUB_ACTIONS.md) for GitHub token permissions and workflow setup. The agent's pull-request and merge capabilities are off by default; do not enable them without reviewing the security guidance and configuring branch protection.

## Using the dashboard

The Home page guides first-time users through a cautious workflow:

1. **Check a project** to analyze findings without changing files.
2. **Suggest fixes** to review proposed changes.
3. If configured, **test fixes on a safe copy** and inspect the verification results.
4. A human reviews and approves or rejects the proposed changes; the assistant does not approve its own work.

Other pages include network metrics and reports, security findings, program behavior results, action history, and GitHub Actions status. Set the assistant token in dashboard Settings if you configured `AGENT_API_TOKEN`.

## Run individual services (development)

The local launcher is the simplest option. For development, run these from separate terminals:

```bash
# Terminal 1: from the backend directory
cd backend
uvicorn app.main:app --reload --port 8002
```

```bash
# Terminal 2: from the backend directory
cd backend
uvicorn app.agent.main:app --reload --port 8001
```

```bash
# Terminal 3: from the frontend directory
cd frontend
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). By default, the Vite proxy expects the monitor on port 8002 for native macOS measurements, while the agent runs on port 8001. Set `VITE_MONITOR_TARGET` if your monitor uses another address. For a built single-origin dashboard, use the quick-start steps above.

## Docker

Docker Compose is intended for demos, servers, and CI. It starts the monitor, agent, and dashboard:

```bash
docker compose up --build
```

Open [http://localhost:8080](http://localhost:8080). The monitor API is on port 8000 and the agent API is on port 8001. In a container, measurements reflect the container/VM environment and per-application attribution may be unavailable; use the native launcher for host-level laptop measurements.

## Free hosted demo (Render)

The repository includes a Render Blueprint at [render.yaml](render.yaml) for a single-container demo. To deploy it, push this repository to GitHub, sign in to Render, choose **New → Blueprint**, and select the repository. Review the generated `AGENT_API_TOKEN` secret and start the deployment. When the build completes, open the provided `onrender.com` address.

This is a demo deployment, not a production hosting recommendation. Free-plan availability and limits can change; confirm the current terms in Render before deploying. Free web services may sleep when idle, and their local filesystem is not durable, so monitoring history and agent data may be lost after a restart or redeploy. Optional AI features require your own provider key and may incur provider charges. Do not put private repositories, sensitive data, or production secrets into a public demo.

The hosted monitor observes the hosting container/server—not a visitor's computer. For your own laptop's network readings, use the [local setup](#quick-start-run-on-your-computer). See [docs/DEPLOY_FREE.md](docs/DEPLOY_FREE.md) for deployment details and post-deploy checks.

## Security scans and command-line use

The repository includes scan workflows and a security policy. To use the local scanning/remediation CLI, install the scanner tools used by the agent (Semgrep, Gitleaks, and Trivy) and configure the repository and policy settings. Review the proposed changes before applying or merging them.

From the `backend` directory, examples include:

```bash
python -m app.agent.cli run --autonomy observe --run-scanners
python -m app.agent.cli run --autonomy propose --run-scanners
python -m app.agent.cli gate --report ../scan-results/security-report.json
```

`observe` is read-only. `propose` produces proposed fixes without applying them to the working tree. Remediation and GitHub write operations require additional configuration; see [docs/USER_GUIDE.md](docs/USER_GUIDE.md) and [docs/GITHUB_ACTIONS.md](docs/GITHUB_ACTIONS.md).

## Data and reports

Network history is stored in SQLite under `backend/data/` during a native run. Docker uses persistent volumes for application data and generated reports. Generate a PDF report from the dashboard or use the monitor API endpoints documented at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). Allow a few minutes for historical measurements to accumulate.

Application traffic is estimated from sampled per-process rates and may not exactly match interface totals. Sampling gaps, shared services, and operating-system limitations can affect attribution. Statistical anomalies are indicators for investigation, not a diagnosis.

## Documentation

- [User guide](docs/USER_GUIDE.md) — setup, dashboard walkthrough, configuration, and agent behavior.
- [Architecture](docs/ARCHITECTURE.md) — service boundaries and workflows.
- [Report generation](backend/REPORTING_README.md) — report endpoints and measurement details.
- [GitHub Actions integration](docs/GITHUB_ACTIONS.md) — CI setup, permissions, and troubleshooting.
- [Distribution guide](docs/DISTRIBUTION.md) — release package and deployment considerations.
- [Evaluation](docs/EVALUATION.md) — evaluation methodology and results.

## Security and limitations

- Review all AI-generated explanations and code changes. Automated suggestions may be incomplete or incorrect.
- Keep tokens and API keys in the local environment file or a secrets manager; never commit them.
- GitHub write and merge behavior is disabled by default. Use least-privilege tokens and require human review through branch protection.
- Program behavior analysis is bounded and cannot guarantee that a program is safe; it complements, but does not replace, review and testing.
- Dockerized monitoring does not provide equivalent access to the host's network/process information on macOS or Windows.
- Some integrations require external tools, credentials, or network access. Without them, the related features may be unavailable or use a clearly identified fallback.

For security concerns, see [SECURITY.md](SECURITY.md).
