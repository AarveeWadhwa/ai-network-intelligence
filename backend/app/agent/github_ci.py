"""Bridge between GitHub Actions and the dashboard (pull model).

GitHub cannot call a service running on your laptop, so the agent *pulls*: it lists the latest runs of the
``agent-security.yml`` workflow and downloads the ``raw-scanner-results`` artifact, which it then analyses.

Security notes
--------------
* The token needs "Actions: read" and "Contents: read" (fine-grained token, one repository).
* GitHub answers artifact downloads with a redirect to a signed storage URL. We follow it manually and do
  NOT send the token there (the default urllib behaviour would forward it to a third-party host).
* Only a fixed allow-list of file names is extracted from the zip, with size limits; paths in the archive
  are never used, so a malicious archive cannot write outside the target folder.
"""
from __future__ import annotations

import io
import json
import re
import subprocess
import zipfile
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from app.agent.config import AgentSettings
from app.agent.git_ops import GitOps

WORKFLOW_FILE = "agent-security.yml"
ARTIFACT_NAME = "raw-scanner-results"
BEHAVIOR_ARTIFACT = "behavior-results"
ALLOWED_FILES = {"semgrep-results.json", "gitleaks-results.json", "trivy-fs-results.json", "trivy-image-results.json", "zap-report.json", "behavior-report.json"}
MAX_FILE_BYTES = 40 * 1024 * 1024
MAX_TOTAL_BYTES = 80 * 1024 * 1024
MAX_SOURCE_BYTES = 160 * 1024 * 1024


class CIError(Exception):
    """A problem talking to GitHub, phrased so it is safe to show to the user."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # noqa: D401 - stop urllib from following redirects itself
        return None


def extract_scan_files(archive: bytes, dest: Path) -> list[str]:
    """Extract only the known scanner outputs from an artifact zip. Never trusts names or sizes in the archive."""
    dest.mkdir(parents=True, exist_ok=True)
    written, total = [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            for info in zf.infolist():
                name = Path(info.filename).name              # drop any directory part: no traversal possible
                if info.is_dir() or name not in ALLOWED_FILES:
                    continue
                if info.file_size > MAX_FILE_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                    raise CIError(f"The scan result '{name}' is unexpectedly large, so it was not imported.")
                data = zf.read(info)[: MAX_FILE_BYTES + 1]
                if len(data) > MAX_FILE_BYTES:
                    raise CIError(f"The scan result '{name}' is unexpectedly large, so it was not imported.")
                total += len(data)
                (dest / name).write_bytes(data)
                written.append(name)
    except zipfile.BadZipFile as error:
        raise CIError("GitHub returned a file that is not a valid scan-results archive.") from error
    return sorted(written)


class GitHubCI:
    def __init__(self, settings: AgentSettings, repo_root: Path):
        self.settings = settings
        self.token = settings.github_token
        self.slug = settings.github_repository or GitOps(settings, repo_root).repository_slug() or ""

    @property
    def configured(self) -> bool:
        return bool(self.token and re.fullmatch(r"[\w.\-]+/[\w.\-]+", self.slug or ""))

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ai-devsecops-agent"}

    def _fail(self, error: Exception, what: str) -> CIError:
        if isinstance(error, HTTPError):
            hint = {401: "The GitHub token is invalid or expired.", 403: "The GitHub token needs Actions: read and Contents: read for this repository, or the rate limit was reached.",
                    404: "GitHub could not find the repository or workflow. Check GITHUB_REPOSITORY and that the workflow file exists on GitHub."}.get(error.code, f"GitHub answered with HTTP {error.code}.")
            return CIError(f"Could not {what}. {hint}")
        return CIError(f"Could not {what}: GitHub is not reachable from this computer.")

    def _get_json(self, path: str, what: str) -> dict[str, Any]:
        request = Request(f"https://api.github.com{path}", headers=self._headers())
        try:
            with build_opener().open(request, timeout=20) as response:
                return json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as error:
            raise self._fail(error, what) from error

    def list_runs(self, limit: int = 8) -> list[dict[str, Any]]:
        data = self._get_json(f"/repos/{self.slug}/actions/workflows/{WORKFLOW_FILE}/runs?per_page={limit}", "list the latest GitHub checks")
        return [{"id": r["id"], "status": r.get("status"), "conclusion": r.get("conclusion"), "branch": r.get("head_branch"),
                 "sha": r.get("head_sha"), "event": r.get("event"), "title": r.get("display_title"), "url": r.get("html_url"),
                 "created_at": r.get("created_at"),
                 "pull_requests": [{"number": p.get("number"), "base_sha": (p.get("base") or {}).get("sha"),
                                    "base_branch": (p.get("base") or {}).get("ref"),
                                    "head_sha": (p.get("head") or {}).get("sha")}
                                   for p in r.get("pull_requests", []) if p.get("number")]}
                for r in data.get("workflow_runs", [])]

    def run_pull_requests(self, run_id: int) -> list[dict[str, Any]]:
        """Read the event-time PR base/head SHAs for an Actions run, including older runs."""
        data = self._get_json(f"/repos/{self.slug}/actions/runs/{int(run_id)}", "read the pull request attached to this check")
        return [{"number": p.get("number"), "base_sha": (p.get("base") or {}).get("sha"),
                 "base_branch": (p.get("base") or {}).get("ref"), "head_sha": (p.get("head") or {}).get("sha")}
                for p in data.get("pull_requests", []) if p.get("number")]

    def changed_files(self, run: dict[str, Any]) -> list[str]:
        """Return only paths changed by the exact commit/PR associated with this Actions run."""
        if run.get("event") == "pull_request":
            pr = next((p for p in run.get("pull_requests", []) if p.get("head_sha") == run.get("sha")), None)
            if not pr or not pr.get("base_sha"):
                raise CIError("GitHub did not identify the pull request for this check. Re-run the workflow before requesting fixes.")
            data = self._get_json(f"/repos/{self.slug}/compare/{pr['base_sha']}...{run['sha']}", "read files changed by this pull request check")
            return sorted({str(item["filename"]) for item in data.get("files", []) if item.get("filename")})
        if run.get("event") == "push":
            data = self._get_json(f"/repos/{self.slug}/commits/{run['sha']}", "read files changed by this commit")
            return sorted({str(item["filename"]) for item in data.get("files", []) if item.get("filename")})
        # Scheduled scans have no single change set to safely attribute findings to.
        return []

    def branch_sha(self, branch: str) -> str | None:
        """Read the live branch head instead of inferring it from possibly stale Actions runs."""
        data = self._get_json(f"/repos/{self.slug}/branches/{branch}", "read the current GitHub branch head")
        sha = (data.get("commit") or {}).get("sha")
        return str(sha) if sha else None

    def list_jobs(self, run_id: int) -> list[dict[str, Any]]:
        data = self._get_json(f"/repos/{self.slug}/actions/runs/{int(run_id)}/jobs?per_page=30", "read the steps of that GitHub check")
        return [{"id": j["id"], "name": j.get("name"), "status": j.get("status"), "conclusion": j.get("conclusion"), "started_at": j.get("started_at"),
                 "completed_at": j.get("completed_at"), "url": j.get("html_url"),
                 "steps": [{"name": st.get("name"), "status": st.get("status"), "conclusion": st.get("conclusion")} for st in j.get("steps", [])]} for j in data.get("jobs", [])]

    def download_results(self, run_id: int, dest: Path, artifact_name: str = ARTIFACT_NAME, required: bool = True) -> list[str]:
        data = self._get_json(f"/repos/{self.slug}/actions/runs/{int(run_id)}/artifacts", "look for the scan results of that check")
        artifact = next((a for a in data.get("artifacts", []) if a.get("name") == artifact_name and not a.get("expired")), None)
        if not artifact and not required:
            return []
        if not artifact:
            raise CIError("That GitHub check has no scan results to import. They may have expired (GitHub keeps them for 90 days) or the scan step failed before uploading.")
        if int(artifact.get("size_in_bytes") or 0) > MAX_TOTAL_BYTES:
            raise CIError("The scan results are unexpectedly large, so they were not imported.")
        request = Request(f"https://api.github.com/repos/{self.slug}/actions/artifacts/{int(artifact['id'])}/zip", headers=self._headers())
        opener = build_opener(_NoRedirect)
        try:
            try:
                opener.open(request, timeout=30)
                raise CIError("GitHub did not provide a download link for the scan results.")
            except HTTPError as redirect:
                if redirect.code not in (301, 302, 303, 307, 308):
                    raise
                location = redirect.headers.get("Location", "")
            if not location.startswith("https://"):
                raise CIError("GitHub returned an unexpected download link.")
            with build_opener().open(Request(location, headers={"User-Agent": "ai-devsecops-agent"}), timeout=60) as response:   # no token here
                archive = response.read(MAX_TOTAL_BYTES + 1)
        except CIError:
            raise
        except (HTTPError, URLError, TimeoutError, OSError) as error:
            raise self._fail(error, "download the scan results") from error
        if len(archive) > MAX_TOTAL_BYTES:
            raise CIError("The scan results are unexpectedly large, so they were not imported.")
        files = extract_scan_files(archive, dest)
        if not files:
            raise CIError("The downloaded archive did not contain any scanner results.")
        return files

    def download_source(self, commit: str, dest: Path) -> Path:
        """Download a bounded source snapshot for the exact checked commit."""
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit or ""):
            raise CIError("GitHub returned an invalid commit id for this check.")
        if (dest / ".git").is_dir():
            existing = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, timeout=10, check=False)
            if existing.returncode == 0:
                return dest
            raise CIError("A previous source download for this check is incomplete. Re-import the check after removing its cached source folder.")
        request = Request(f"https://api.github.com/repos/{self.slug}/zipball/{commit}", headers=self._headers())
        try:
            try:
                build_opener(_NoRedirect).open(request, timeout=30)
                raise CIError("GitHub did not provide a source download link.")
            except HTTPError as redirect:
                if redirect.code not in (301, 302, 303, 307, 308):
                    raise
                location = redirect.headers.get("Location", "")
            if not location.startswith("https://"):
                raise CIError("GitHub returned an unexpected source download link.")
            with build_opener().open(Request(location, headers={"User-Agent": "ai-devsecops-agent"}), timeout=60) as response:
                archive = response.read(MAX_SOURCE_BYTES + 1)
        except CIError:
            raise
        except (HTTPError, URLError, TimeoutError, OSError) as error:
            raise self._fail(error, "download the checked source") from error
        if len(archive) > MAX_SOURCE_BYTES:
            raise CIError("The checked source archive is too large to prepare for fixes (limit: 160 MB).")

        dest.mkdir(parents=True, exist_ok=True)
        total = 0
        root = None
        try:
            with zipfile.ZipFile(io.BytesIO(archive)) as zf:
                for info in zf.infolist():
                    parts = Path(info.filename).parts
                    if not parts or Path(info.filename).is_absolute() or ".." in parts:
                        continue
                    if len(parts) < 2:
                        continue
                    rel = Path(*parts[1:])
                    if not rel.parts:
                        continue
                    # Do not extract symlinks or repository metadata.
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == 0o120000 or ".git" in rel.parts:
                        continue
                    target = (dest / rel).resolve()
                    if dest.resolve() not in target.parents and target != dest.resolve():
                        continue
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    total += info.file_size
                    if total > MAX_SOURCE_BYTES:
                        raise CIError("The checked source expands beyond the 160 MB safety limit.")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, target.open("wb") as out:
                        out.write(src.read(MAX_SOURCE_BYTES + 1))
                    if root is None:
                        root = dest
        except (zipfile.BadZipFile, OSError) as error:
            raise CIError("GitHub returned a source archive that could not be safely unpacked.") from error
        if root is None or not any(dest.iterdir()):
            raise CIError("The checked source archive was empty.")
        init = subprocess.run(["git", "init", str(dest)], capture_output=True, text=True, timeout=30, check=False)
        if init.returncode:
            raise CIError("The checked source could not be prepared for a safe fix test.")
        subprocess.run(["git", "-C", str(dest), "add", "-A"], capture_output=True, timeout=60, check=False)
        commit_result = subprocess.run(
            ["git", "-C", str(dest), "-c", "user.name=AI DevSecOps Agent", "-c",
             "user.email=devsecops-agent@users.noreply.github.com", "-c", "commit.gpgsign=false",
             "commit", "-m", f"Checked GitHub source {commit}"],
            capture_output=True, text=True, timeout=120, check=False,
        )
        if commit_result.returncode:
            raise CIError("The checked source could not be committed to a temporary safe-copy repository.")
        return dest
