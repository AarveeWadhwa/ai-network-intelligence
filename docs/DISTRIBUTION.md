# Taking this to your industry: how it should work and why

## The one fact that shapes everything

A website cannot read the network of the person who opens it. Browsers deliberately block pages from seeing network
adapters, other programs' traffic, or running system tools; otherwise any site could spy on you. If you deploy this
app to a server, the network monitor measures **the server**, not a visitor's laptop. To show a person *their own* network
configuration, something must run **on their computer**. That is a property of the web, not of this project; every commercial
monitoring product (Datadog, Wireshark, Zabbix, endpoint agents) solves it the same way: a small local component.

## Options

| Option | What the user does | Real adapter / per-app data | Status |
|---|---|---|---|
| **A. Local package** (recommended) | Download one zip from GitHub Releases, run one command | Yes, both | **Built.** `scripts/run_local.py` + `release.yml` |
| B. Browser measurements | Nothing, just open the site | Only latency / speed / loss to your server | Not built; good for a public demo |
| C. Small collector + web dashboard | Install a collector once; dashboard shows many devices | Yes | Not built; needs accounts and per-device keys |

**Recommendation:** ship **A** now (it is what you described: the program is sent to the industry through GitHub). Add **B** later if you
want people to try something without installing anything. Choose **C** only if the company wants one central view of many laptops; that is a larger
product with consent, authentication, data protection and retention to design first.

## How option A works

1. You merge to `main`. The pipeline scans, tests and gates the change.
2. You tag a release: `git tag v1.0.0 && git push origin v1.0.0`. `release.yml` runs the tests, builds the dashboard,
   assembles `network-intelligence-v1.0.0.zip`, adds a SHA-256 checksum and a signed **build provenance attestation**, and publishes a GitHub Release.
3. The company downloads the zip from the Release page (a private repository works too), then:
   ```
   pip install -r backend/requirements.txt
   python scripts/run_local.py        # opens http://127.0.0.1:8001
   ```
   Everything runs on their machine and binds to `127.0.0.1` only. The monitor reads their real network counters.
4. Verify a download: `sha256sum -c network-intelligence-v1.0.0.zip.sha256`, and `gh attestation verify <zip> --repo owner/repo`.

**Docker caveat:** Docker Desktop on macOS and Windows runs containers inside a virtual machine, so a containerised monitor sees the VM's
network, not the laptop's. Use `run_local.py` (native) for the monitor. `docker-compose.yml` is for servers, demos and CI.

## What "DevSecOps implemented" means here, and where it lives

| Practice | Where |
|---|---|
| Shift-left scanning on every push and PR | `agent-security.yml` (Semgrep, Gitleaks, Trivy), your original `devsecops.yml` |
| Quality gate that blocks merges | `security-policy.json` + required status checks (see GITHUB_ACTIONS.md) |
| Secrets protection | Gitleaks in CI, secret scanning push protection (enable in settings), secrets never sent to the AI or stored |
| Dependency and container security | Trivy, Dependabot (`.github/dependabot.yml`), Trivy image scan |
| Dynamic testing (DAST) | OWASP ZAP baseline against the running container |
| Untrusted program analysis | Program sandbox job: isolated Docker run with resource limits |
| Automated, human-approved remediation | Agent proposes, a named person approves, the agent cannot merge |
| Supply-chain integrity | Release checksums and provenance attestation |
| Audit trail | Action register (History page), approvals record who decided |
| Least privilege | Read-only default tokens, per-job permissions, read-only Actions token for the dashboard |

## Checklist before you hand it over

- [ ] Branch protection on `main` with the required checks and one human review
- [ ] Secret scanning with push protection and Dependabot alerts enabled
- [ ] Rotate any key that has ever been in a file you shared (the Gemini key that was in your `.env`)
- [ ] Decide who owns `.github/CODEOWNERS` for `security-policy.json` and `.github/workflows/`
- [ ] Pin third-party actions to commit SHAs once the pipeline is stable (tags can move)
- [ ] Tag a release, download it on a clean machine, run `run_local.py`, confirm the Network page shows that machine's numbers
- [ ] Run the example programs through `submissions/` once to show the gate failing as designed

## Honest limits

* The sandbox protects the machine that runs it only if **Docker** is the backend. The `local` backend is for trusted code on a development machine.
* Behaviour detection is based on observed CPU, memory and process counts in a short run. A program that waits before misbehaving, or only
  misbehaves with certain input, can pass. It complements code review; it does not replace it.
* Python and shell programs are supported. JavaScript and compiled programs are scanned statically only for now.
* The release workflow and the new CI jobs have not been run on GitHub from my side; expect to adjust once on the first real run.
