# Evaluation (Phase 6)

Reproduce: `python evaluation/evaluate.py` (needs `semgrep` and `gitleaks` on PATH; add Trivy to also score dependency findings;
`--use-gemini` uses your key). Raw output: `evaluation/results/evaluation_results.json`; sample PR text: `evaluation/results/sample_pr_description.md`.

## Method

* **Corpus:** `evaluation/vulnerable_samples/` has 10 planted code weaknesses (SQL injection x2, YAML/pickle deserialisation,
  weak hash, disabled TLS verification, `shell=True`, `os.system`, `eval`, debug mode), 3 vulnerable pinned dependencies, and
  7 **decoys** (code that looks risky but is safe) used to measure false positives. A hard-coded AWS-style key is generated at
  runtime into a temp repo so the repository itself never contains a credential.
* **Ground truth:** `ground_truth.json` identifies each weakness by file plus a substring of the vulnerable line (robust to line shifts).
* **Pipeline run:** a throw-away git repo is built from the corpus, the real scanners run, then the agent runs in `observe`
  and `remediate` modes, re-scanning the patched branch to verify.

## Results from the run included in this delivery

Environment: Semgrep 1.188 with the project rules, Gitleaks 8.21.2, **no Trivy**, **no Gemini** (knowledge-base reasoning). Single run.

| Metric | Result |
|---|---|
| Planted weaknesses evaluated (code + secret) | 11 (3 dependency items not evaluated: Trivy unavailable) |
| True positives / false negatives | 11 / 0 |
| False positives on 7 decoys | 0 |
| Precision / recall / F1 | 1.00 / 1.00 / 1.00 |
| Findings detected | 11 (Semgrep 10, Gitleaks 1) |
| Fixes proposed (files) | 2 patches covering 10 findings |
| Findings resolved, verified by re-scan | 10 / 10 targeted (100%) |
| New findings introduced by the fixes | 0 |
| Left for a human | 1 (`pickle.loads`: no safe automatic fix exists) |
| Autonomous resolution rate | 10 / 11 = 90.9% |
| Human intervention rate | 1 / 11 = 9.1% (+ mandatory review of the PR, always) |
| Wall-clock | scan ~32 s, remediate + verify ~63 s |

### How to read these numbers (important)

These results are a **smoke test, not an independent benchmark.** The rules, the corpus and the ground truth were written by the
same author, so 100% precision/recall mostly shows the pipeline is wired correctly and the rules match what they were written for.
For a defensible claim, also (a) scan a real third-party vulnerable app (e.g. OWASP Juice Shop or DVWA-style Python projects) with the
registry rules (`p/python`) and hand-label a sample of findings, and (b) run with Gemini enabled and report how often its explanations
and `assisted` patches were correct on review. Automatic fixes are **syntactically valid and re-scan clean**, which is not the same as
**behaviourally correct**: that is exactly why every patch carries follow-ups and requires human review.

## Manual vs AI-assisted remediation

`evaluation/manual_baseline.csv` is a template. Have a teammate fix the same findings by hand (locate, change, test), record minutes
per finding, and run `python evaluation/evaluate.py --manual-csv evaluation/manual_baseline.csv`. The harness reports minutes per fix for
both. Count your own review time on the AI side too; the machine time alone is not a fair comparison.

## Agent autonomy vs human intervention

| Activity | Agent | Human |
|---|---|---|
| Scan, normalise, correlate, prioritise, explain | autonomous | none |
| Generate and verify patches | autonomous | none |
| Open pull request | autonomous (if enabled) | none |
| Review diff, approve, merge | **never** | **always required** |
| Credential rotation, history purge, schema/hash migrations | listed as follow-ups | required |
| Weaknesses with no safe automatic fix | escalated | required |

## Test inventory

45 automated tests run in your existing CI command (`pytest backend/`): 6 original + 39 new covering parsers (including secret
redaction and fingerprint stability), policy gate (ignore paths, expiring exceptions, missing scanners), correlation, prioritisation,
every fixer plus guard-rails (protected paths, traversal, invalid patches, shell metacharacters), runtime correlation, the full agent
loop on a real git repo (isolation, verification, revert on failure, memory-based escalation, approval rules), and the HTTP API
(token enforcement, scan_dir traversal blocked), plus regression tests for scope filtering, short AI plans, npm/pip dependency fixes, uncommitted-file handling and unverifiable fixes.

## Screenshots

`docs/screenshots/` contains dashboard captures (desktop and phone) taken from a real run of the agent service on the evaluation corpus.
Retake them from your own run (with Gemini and Trivy enabled) for the final report.
