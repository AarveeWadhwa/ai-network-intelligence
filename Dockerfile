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

# git is required by the agent for isolated remediation worktrees. Install the same
# scanner tools used by the GitHub workflow so local scans can run in the agent image.
ARG GITLEAKS_VERSION=8.21.2
ARG TRIVY_VERSION=0.77.0
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git tar \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) gitleaks_arch=x64; trivy_arch=64bit ;; \
      arm64) gitleaks_arch=arm64; trivy_arch=ARM64 ;; \
      *) echo "Unsupported scanner architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    gitleaks_base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"; \
    gitleaks_archive="gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz"; \
    curl -fsSL "${gitleaks_base}/${gitleaks_archive}" -o /tmp/gitleaks.tar.gz; \
    curl -fsSL "${gitleaks_base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" -o /tmp/gitleaks-checksums.txt; \
    (cd /tmp && grep " ${gitleaks_archive}$" gitleaks-checksums.txt | sha256sum -c -); \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
    trivy_base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    trivy_archive="trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"; \
    curl -fsSL "${trivy_base}/${trivy_archive}" -o /tmp/trivy.tar.gz; \
    curl -fsSL "${trivy_base}/trivy_${TRIVY_VERSION}_checksums.txt" -o /tmp/trivy-checksums.txt; \
    (cd /tmp && grep " ${trivy_archive}$" trivy-checksums.txt | sha256sum -c -); \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    rm -f /tmp/gitleaks.tar.gz /tmp/gitleaks-checksums.txt /tmp/trivy.tar.gz /tmp/trivy-checksums.txt; \
    semgrep --version; gitleaks version; trivy --version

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
