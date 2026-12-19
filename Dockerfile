FROM node:22-alpine AS frontend-build
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Backend image: network-monitoring API and DevSecOps agent service.
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# git is required by the agent for isolated remediation worktrees. Semgrep is
# installed from requirements.txt; Gitleaks and Trivy run in CI or can be installed locally.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

COPY backend/app ./app
COPY scripts/run_hosted.py ./scripts/run_hosted.py
COPY security-policy.json /srv/security-policy.json
COPY docker/nettop-shim.sh /usr/local/bin/nettop
COPY --from=frontend-build /frontend/dist /srv/frontend/dist

# Run as an unprivileged user; data lives on a volume.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /srv/app/data /srv/app/generated_reports \
    && chown -R appuser:appuser /srv/app
USER appuser

ENV AGENT_POLICY_PATH=/srv/security-policy.json \
    AGENT_DATA_DIR=/srv/app/data/agent

EXPOSE 8000 8001
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT','8000'),timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
