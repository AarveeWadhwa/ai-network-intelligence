"""Git and GitHub operations for remediation (Phase 3).

Safety properties
-----------------
* Work happens in a throw-away ``git worktree`` on a new ``agent/...`` branch: the developer's
  checkout, index and uncommitted work are never touched.
* The agent never pushes to or merges into the base branch directly. It opens a pull request;
  merging requires a recorded human approval (see ``approval.py``).
* Network side effects (push, PR) are off by default (dry-run) and need AGENT_PUSH_ENABLED=true plus a token.
* Tokens are passed via an HTTP header for a single command and scrubbed from any error text.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from app.agent.config import AgentSettings
from app.agent.models import FixProposal

AGENT_NAME = "AI DevSecOps Agent"
AGENT_EMAIL = "devsecops-agent@users.noreply.github.com"


class GitError(Exception):
    pass


@dataclass
class Worktree:
    path: Path
    branch: str
    base_sha: str


class GitOps:
    def __init__(self, settings: AgentSettings, repo_root: Path):
        self.settings = settings
        self.repo_root = Path(repo_root)

    # -- low level -----------------------------------------------------
    def _git(self, *args: str, cwd: Path | None = None, check: bool = True, config: list[str] | None = None) -> subprocess.CompletedProcess:
        cmd = ["git"]
        for c in config or []:
            cmd += ["-c", c]
        cmd += list(args)
        env = {"GIT_TERMINAL_PROMPT": "0", "PATH": __import__("os").environ.get("PATH", "")}
        proc = subprocess.run(cmd, cwd=cwd or self.repo_root, capture_output=True, text=True, timeout=120, check=False, env=env)
        if check and proc.returncode != 0:
            raise GitError(self._scrub(f"git {args[0]} failed: {(proc.stderr or proc.stdout).strip()[:400]}"))
        return proc

    def _scrub(self, text: str) -> str:
        for secret in filter(None, [self.settings.github_token, self._auth_header_value()]):
            text = text.replace(secret, "***")
        return text

    def _auth_header_value(self) -> str:
        if not self.settings.github_token:
            return ""
        return base64.b64encode(f"x-access-token:{self.settings.github_token}".encode()).decode()

    def is_repo(self) -> bool:
        return self._git("rev-parse", "--is-inside-work-tree", check=False).stdout.strip() == "true"

    def head_sha(self) -> str:
        return self._git("rev-parse", "HEAD").stdout.strip()

    # -- worktree lifecycle -------------------------------------------
    def fetch_commit(self, commit_sha: str) -> None:
        """Fetch an exact remote commit using the configured token without embedding it in the remote URL."""
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha or ""):
            raise GitError("the checked GitHub commit id is invalid")
        if not self.is_repo():
            raise GitError("the configured project folder is not a git repository")
        remote = self._git("remote", "get-url", "origin", check=False).stdout.strip()
        match = re.search(r"github\.com[:/]([\w.\-]+/[\w.\-]+?)(?:\.git)?$", remote)
        if not match or match.group(1).lower() != (self.repository_slug() or "").lower():
            raise GitError("the local origin does not match the configured GitHub repository")
        if not self.settings.github_token:
            raise GitError("a GitHub token is required to fetch the checked commit")
        header = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {self._auth_header_value()}"
        self._git("fetch", "--no-tags", "origin", commit_sha, config=[header])
        exists = self._git("cat-file", "-e", f"{commit_sha}^{{commit}}", check=False)
        if exists.returncode != 0:
            raise GitError("the checked commit was not available from the configured GitHub repository")

    def create_worktree(self, run_id: str, base_sha: str | None = None) -> Worktree:
        if not self.is_repo():
            raise GitError("target directory is not a git repository")
        branch = f"agent/fix-{run_id}"
        path = Path(tempfile.mkdtemp(prefix=f"agent-wt-{run_id}-"))
        shutil.rmtree(path)                                  # git requires the directory not to exist
        base = base_sha or self.head_sha()
        self._git("worktree", "add", "-b", branch, str(path), base)
        return Worktree(path=path, branch=branch, base_sha=base)

    def apply_proposals(self, wt: Worktree, proposals: list[FixProposal]) -> tuple[list[FixProposal], list[dict[str, str]], list[str]]:
        """Write patches into the safe copy.

        The safe copy starts from your last commit. If a file has uncommitted edits (or is not committed yet) the
        patch is still applied on top of your *current* version of the file, and the agent warns you so the pull
        request is not a surprise.
        """
        applied, rejected, warnings = [], [], []
        for p in proposals:
            target = (wt.path / p.file).resolve()
            try:
                target.relative_to(wt.path.resolve())
            except ValueError:
                rejected.append({"proposal_id": p.proposal_id, "reason": "path escapes repository"})
                continue
            if any(p.file == x.rstrip("/") or p.file.startswith(x) for x in self.settings.protected_paths):
                rejected.append({"proposal_id": p.proposal_id, "reason": "protected path"})
                continue
            if not target.is_file():
                warnings.append(f"{p.file} is not committed to git yet, so it was added to the safe copy as a new file.")
            elif target.read_text(encoding="utf-8") != p.original_text:
                warnings.append(f"{p.file} has uncommitted edits; the safe copy includes your current version of it plus the fix.")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(p.patched_text, encoding="utf-8")
            applied.append(p)
        return applied, rejected, warnings

    def commit(self, wt: Worktree, message: str) -> str:
        self._git("add", "-A", cwd=wt.path)
        if not self._git("status", "--porcelain", cwd=wt.path).stdout.strip():
            raise GitError("nothing to commit")
        self._git("commit", "-m", message, cwd=wt.path,
                  config=[f"user.name={AGENT_NAME}", f"user.email={AGENT_EMAIL}", "commit.gpgsign=false"])
        return self._git("rev-parse", "HEAD", cwd=wt.path).stdout.strip()

    def remove_worktree(self, wt: Worktree, delete_branch: bool = False) -> None:
        self._git("worktree", "remove", "--force", str(wt.path), check=False)
        shutil.rmtree(wt.path, ignore_errors=True)
        self._git("worktree", "prune", check=False)
        if delete_branch:
            self._git("branch", "-D", wt.branch, check=False)

    # -- GitHub --------------------------------------------------------
    def repository_slug(self) -> str | None:
        if self.settings.github_repository:
            return self.settings.github_repository
        url = self._git("remote", "get-url", "origin", check=False).stdout.strip()
        m = re.search(r"github\.com[:/]([\w.\-]+/[\w.\-]+?)(?:\.git)?$", url)
        return m.group(1) if m else None

    @property
    def remote_enabled(self) -> bool:
        return bool(self.settings.push_enabled and self.settings.github_token and self.repository_slug())

    def push(self, wt: Worktree) -> None:
        if not self.remote_enabled:
            raise GitError("push disabled (set AGENT_PUSH_ENABLED=true and provide GITHUB_TOKEN)")
        header = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {self._auth_header_value()}"
        self._git("push", "origin", f"{wt.branch}:{wt.branch}", cwd=wt.path, config=[header])

    def _api(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        request = Request(f"https://api.github.com{path}", method=method,
                          data=json.dumps(payload).encode() if payload is not None else None,
                          headers={"Authorization": f"Bearer {self.settings.github_token}", "Accept": "application/vnd.github+json",
                                   "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json", "User-Agent": "ai-devsecops-agent"})
        try:
            with urlopen(request, timeout=30) as response:
                return json.loads(response.read().decode() or "{}")
        except HTTPError as error:
            try:
                detail = json.loads(error.read().decode("utf-8")).get("message", "")
            except (UnicodeDecodeError, ValueError, AttributeError):
                detail = ""
            suffix = f": {self._scrub(str(detail)[:240])}" if detail else ""
            raise GitError(f"GitHub API {method} {path.split('?')[0]} failed with HTTP {error.code}{suffix}") from error
        except (URLError, TimeoutError, OSError) as error:
            raise GitError(f"GitHub API unreachable: {type(error).__name__}") from error

    def create_pull_request(self, branch: str, title: str, body: str) -> dict[str, Any]:
        slug = self.repository_slug()
        pr = self._api("POST", f"/repos/{slug}/pulls", {"title": title, "head": branch, "base": self.settings.base_branch,
                                                         "body": body, "draft": False, "maintainer_can_modify": True})
        try:
            self._api("POST", f"/repos/{slug}/issues/{pr['number']}/labels", {"labels": ["security", "ai-generated", "needs-human-review"]})
        except GitError:
            pass                                             # labels are cosmetic
        return {"url": pr.get("html_url"), "number": pr.get("number")}

    def merge_pull_request(self, number: int) -> dict[str, Any]:
        slug = self.repository_slug()
        pr = self._api("GET", f"/repos/{slug}/pulls/{number}")
        if pr.get("merged"):
            return {"merged": True}
        if pr.get("state") != "open":
            raise GitError("GitHub cannot merge this pull request because it is no longer open.")
        if pr.get("mergeable") is False:
            raise GitError("GitHub cannot merge this pull request because it conflicts with the base branch. Update the branch or resolve the conflicts on GitHub, then retry.")
        return self._api("PUT", f"/repos/{self.repository_slug()}/pulls/{number}/merge", {"merge_method": "squash"})

    def branch_sha(self, branch: str) -> str | None:
        data = self._api("GET", f"/repos/{self.repository_slug()}/branches/{quote(branch, safe='')}")
        sha = (data.get("commit") or {}).get("sha")
        return str(sha) if sha else None
