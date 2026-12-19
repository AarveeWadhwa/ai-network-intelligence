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
# installed from requirements.txt; install pinned Gitleaks and Trivy binaries for local scans.
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.77.0
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git tar \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

# Verify release archives against pinned SHA-256 values before installing. The
# values below cover Render's amd64 and arm64 builders.
RUN set -eux; \
        case "${TARGETARCH:-amd64}" in \
            amd64) \
                gitleaks_arch=linux_x64; \
                gitleaks_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
                trivy_arch=Linux-64bit; \
                trivy_sha=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
            arm64) \
                gitleaks_arch=linux_arm64; \
                gitleaks_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
                trivy_arch=Linux-ARM64; \
                trivy_sha=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
            *) echo "Unsupported scanner architecture: ${TARGETARCH}" >&2; exit 1 ;; \
        esac; \
        gitleaks_archive="gitleaks_${GITLEAKS_VERSION}_${gitleaks_arch}.tar.gz"; \
        trivy_archive="trivy_${TRIVY_VERSION}_${trivy_arch}.tar.gz"; \
        curl --retry 3 --retry-all-errors -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${gitleaks_archive}" -o /tmp/gitleaks.tar.gz; \
        echo "${gitleaks_sha}  /tmp/gitleaks.tar.gz" | sha256sum -c -; \
        tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
        curl --retry 3 --retry-all-errors -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${trivy_archive}" -o /tmp/trivy.tar.gz; \
        echo "${trivy_sha}  /tmp/trivy.tar.gz" | sha256sum -c -; \
        tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
        rm -f /tmp/gitleaks.tar.gz /tmp/trivy.tar.gz; \
        gitleaks version; trivy --version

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
