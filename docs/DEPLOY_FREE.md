# Free hosted demo on Render

This setup runs the dashboard, network monitor, and agent in one Docker web service. It is intended for a temporary public demo. The monitor sees the hosted container/server, not the computer of someone visiting the site.

## Before you begin

- Push the project to a GitHub repository that Render can access.
- Confirm Render currently offers a free Docker web service for your account and region. Free-plan features and limits may change.
- Do not use this demo for confidential repositories, sensitive telemetry, or production workloads.

## Deploy

1. Sign in to Render and choose **New → Blueprint**.
2. Connect the GitHub repository containing this project.
3. Render detects the root `render.yaml`. Review the service settings and create the service.
4. Wait for the Docker build and deploy to finish, then open the Render-provided URL.
5. In the Render service's **Environment** settings, view or set the generated `AGENT_API_TOKEN`. Enter that value in the dashboard Settings only if you intend to use state-changing agent endpoints.
6. If desired, add `GEMINI_API_KEY` as a secret environment variable for Gemini-assisted security analysis. Add `OPENAI_API_KEY` only if you want the optional OpenAI report interpretation. Provider access and usage may cost money even when the hosting plan is free.

`AGENT_PUSH_ENABLED` and `AGENT_ALLOW_MERGE` are set to `false` in the Blueprint. Keep them disabled for a public demo. The deployment does not configure a GitHub token or repository by default.

## Verify the deployment

- Open the root site URL and confirm that the dashboard loads.
- Open `<your-service-url>/health`; it should return a healthy response.
- In the dashboard's Network page, expect measurements from the hosted service's environment, not your personal computer.
- Generate a report and confirm the API responds. Allow time for samples to accumulate first.

## Free-tier limitations

- Free web services may spin down after inactivity and take time to start on the next visit.
- The container filesystem is ephemeral without a paid persistent disk. SQLite history, reports, and agent state can disappear after restarts, redeploys, or instance replacement.
- CPU, memory, build time, and monthly usage are limited. The hosted image includes Gitleaks and Trivy for agent scans; Trivy may need to download its vulnerability database on the first scan, which uses network and memory. GitHub Actions scans remain separate.
- The monitor runs in a Linux container. It cannot access a visitor's network adapters or macOS `nettop` process measurements.
- Internet-facing agent endpoints should be treated as public attack surface. Keep generated credentials private, leave GitHub write/merge disabled, and only share the URL with intended demo users.
- This project does not include user accounts or per-user authorization for dashboard data. Do not treat the dashboard token as a replacement for an identity/access-control system.

For laptop-local measurements, follow the repository's [local quick start](../README.md#quick-start-run-on-your-computer) instead.
