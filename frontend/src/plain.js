// Plain-language layer: turns scanner jargon into words a first-time user understands.

export const SEVERITY = {
  critical: { word: "Urgent", rank: 4, blurb: "Fix as soon as possible" },
  high: { word: "Important", rank: 3, blurb: "Fix this week" },
  medium: { word: "Worth fixing", rank: 2, blurb: "Fix when convenient" },
  low: { word: "Minor", rank: 1, blurb: "Low risk" },
  info: { word: "Note", rank: 0, blurb: "For your information" },
};
export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export const AUTONOMY = {
  observe: { label: "Look and explain", detail: "Scans the project and explains every problem. Changes nothing." },
  propose: { label: "Suggest fixes", detail: "Also writes a fix for each problem it can handle. Still changes nothing." },
  remediate: { label: "Fix on a safe copy", detail: "Applies the fixes to a separate copy of your code, re-scans to prove they work, and asks you to approve. Your own code stays untouched." },
};

const TOPICS = [
  { match: ["sql-injection", "cwe-89"], title: "Database request built from raw user text",
    plain: "The code builds a database request by gluing in text a visitor typed. Someone could type tricks that make the database reveal or change information it should protect." },
  { match: ["subprocess-shell", "os-system", "cwe-78"], title: "Computer command built from user text",
    plain: "The program runs a command on the server using text that may come from a visitor. Someone could add their own commands and take control of the machine." },
  { match: ["yaml-unsafe", "cwe-502", "pickle"], title: "Unsafe way of opening saved data",
    plain: "The code opens saved data in a way that can also run hidden instructions. A booby-trapped file could run code on your server." },
  { match: ["weak-hash", "md5", "cwe-327"], title: "Weak scrambling of data",
    plain: "The code uses an outdated method to scramble data or passwords. Modern computers can break it quickly, so leaked passwords could be recovered." },
  { match: ["tls-verification", "cwe-295"], title: "Secure-connection check switched off",
    plain: "The program talks to another service without checking who is on the other end. Someone on the same network could pose as that service and read or change the traffic." },
  { match: ["debug-mode", "cwe-489"], title: "Developer test mode left on",
    plain: "The app runs in a testing mode that shows internal details and can let outsiders run code. It is fine on your laptop, but not on a live site." },
  { match: ["eval-dynamic", "cwe-95"], title: "Text being run as program code",
    plain: "The code treats text as instructions and runs it. If a visitor controls that text, they control your program." },
  { match: ["cwe-798", "aws", "secret"], title: "A password or key is written inside the code",
    plain: "A secret key is saved in a file that anyone with access to the project can read, including its history. Treat it as already stolen." },
  { match: ["behavior.cpu_sustained", "busy-loop"], title: "Program keeps the processor busy",
    plain: "When the program was run in a sealed test box it used most of a processor core without ever pausing. On a real computer this slows everything else down and can be used to waste or steal computing power." },
  { match: ["behavior.memory_exhaustion", "unbounded-growth"], title: "Program tries to use all of the memory",
    plain: "The program kept asking for more and more memory until the test box stopped it. On a real computer this can freeze the machine or crash other programs." },
  { match: ["behavior.memory_growth"], title: "Program's memory use keeps growing",
    plain: "Memory use climbed steadily and never levelled off. That is the pattern of a memory leak, and eventually the program would run out of memory." },
  { match: ["behavior.process_explosion", "process-spawn", "os-fork"], title: "Program starts a flood of new processes",
    plain: "The program kept launching copies of itself or other programs. This is how a fork bomb brings a computer down." },
  { match: ["behavior."], title: "Unusual program behaviour",
    plain: "The program did something unusual when it was run in the sealed test box. Open the details to see what was measured." },
  { match: ["ds002"], title: "Container runs as the all-powerful root user",
    plain: "The container runs its program with full administrator rights. If an attacker gets into the app, they get those rights too. Switching to an ordinary user is the usual fix, but for a web server it also means changing the port it listens on, so a person has to make that change." },
  { match: ["ds026"], title: "Container has no health check",
    plain: "Nothing tells the platform when this container is broken, so a crashed app can keep receiving visitors." },
  { match: ["mktemp", "cwe-377"], title: "Temporary file created unsafely",
    plain: "The code creates temporary files in a way another program could hijack." },
];

export function describeFinding(f) {
  const hay = `${f.rule_id} ${(f.cwe || []).join(" ")} ${f.category}`.toLowerCase();
  if (f.category === "dependency" || f.category === "container") {
    return { title: `${f.package || "A library"} has a known weakness`,
      plain: `The add-on library ${f.package || ""} ${f.installed_version || ""} has a publicly known security hole${f.fixed_version ? `, fixed in version ${f.fixed_version}` : ""}. Attackers know about it, so updating is the usual fix.` };
  }
  const hit = TOPICS.find((t) => t.match.some((m) => hay.includes(m)));
  if (hit) return hit;
  return { title: f.title, plain: f.remediation?.explanation || f.description || "The scanner flagged this as risky." };
}

const REASONS = [
  ["no safe automatic fix", "The assistant has no safe automatic fix for this kind of problem."],
  ["not valid python", "The assistant's attempt did not produce valid code, so it was discarded."],
  ["protected", "This file is protected, so the assistant will not touch it."],
  ["failed verification", "Earlier fix attempts did not pass the re-check."],
  ["rejected by verification", "The fix did not pass the re-check and was undone."],
  ["comes from another package", "This library is installed by another package, so it can't be updated directly."],
  ["not pinned", "This library is installed by another package, so it can't be updated directly."],
  ["no patched version", "The library's authors have not published a patched version yet."],
  ["already allows", "Your package file already allows the patched version. Run the update command it mentions to refresh the lock file."],
  ["guard-rail", "The assistant stopped at its safety limit for one batch of changes. Run it again to continue."],
  ["no line number", "The scanner did not say which line is affected."],
];
export const plainReason = (r) => (REASONS.find(([k]) => (r || "").toLowerCase().includes(k)) || [null, r])[1];

export const VERDICT = {
  dangerous: { tone: "bad", sentence: "It tried to use up all of the memory or processes the test box allowed." },
  suspicious: { tone: "warn", sentence: "It uses a worrying amount of resources." },
  review: { tone: "warn", sentence: "A person should look at it before it is used." },
  clean: { tone: "good", sentence: "Nothing alarming was seen." },
};

export const SCANNER_NAMES = { semgrep: "Code scanner", gitleaks: "Secret finder", trivy: "Library scanner", zap: "Live attack test", sandbox: "Program sandbox", "trivy-image": "Container scanner" };
export const CATEGORY_NAMES = { sast: "Code", secret: "Passwords and keys", dependency: "Libraries", container: "Containers", iac: "Config files", dast: "Running app", behavior: "Program behaviour" };

export const STAGES = {
  "Scan, Normalize and Gate": { label: "Code and library scan", help: "Looks for code flaws, leaked passwords and vulnerable libraries, then applies your safety rules." },
  "AI Agent Analysis (read-only)": { label: "AI analysis", help: "The assistant explains the results and drafts fixes. It changes nothing." },
  "Container Image Scan": { label: "Container check", help: "Checks the packaged app for known weaknesses." },
  "OWASP ZAP Baseline (DAST)": { label: "Live attack test", help: "Starts the app and probes it the way an attacker would." },
  "Program Behavior Sandbox": { label: "Program sandbox", help: "Runs submitted programs in a sealed box and measures CPU and memory." },
};
export const RUN_WORDS = {
  success: { word: "Passed", tone: "good" }, failure: { word: "Found problems", tone: "bad" }, cancelled: { word: "Cancelled", tone: "plain" },
  skipped: { word: "Skipped", tone: "plain" }, in_progress: { word: "Running", tone: "warn" }, queued: { word: "Waiting", tone: "warn" },
};
export const runWord = (r) => RUN_WORDS[r.status === "completed" ? r.conclusion : r.status] || { word: r.status === "completed" ? "Finished" : "Running", tone: "plain" };
export function seconds(a, b) {
  if (!a || !b) return null;
  const s = Math.max(0, Math.round((new Date(b) - new Date(a)) / 1000));
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
}

export const EXAMPLE_PROGRAMS = [
  { id: "polite", label: "A well-behaved program", name: "well behaved", code: "import time\n\ntotal = 0\nfor i in range(8):\n    total += sum(range(200_000))\n    time.sleep(0.4)\nprint('done', total)\n" },
  { id: "cpu", label: "A program that burns CPU", name: "cpu hog", code: "import math\n\nx = 0.0\nwhile True:\n    x += math.sqrt(12345.678) * math.sin(x)\n" },
  { id: "mem", label: "A program that eats memory", name: "memory bomb", code: "import time\n\nhoard = []\nwhile True:\n    hoard.append(bytearray(40 * 1024 * 1024))\n    time.sleep(0.1)\n" },
];

export const FIX_WORDS = {
  auto: { word: "Assistant can fix", tone: "good" },
  assisted: { word: "Assistant can suggest", tone: "warn" },
  manual: { word: "Needs you", tone: "bad" },
};

export function shortFile(path) {
  if (!path) return "";
  return path.split("/").slice(-1)[0];
}
export function whereText(f) {
  if (!f.file) return f.metadata?.paths?.[0] || "Running application";
  return `${shortFile(f.file)}${f.line_start ? `, line ${f.line_start}` : ""}`;
}

export function formatWhen(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  const now = new Date();
  const time = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const days = Math.round((new Date(now.toDateString()) - new Date(d.toDateString())) / 86400000);
  if (days === 0) return `Today at ${time}`;
  if (days === 1) return `Yesterday at ${time}`;
  return `${d.toLocaleDateString([], { month: "short", day: "numeric" })} at ${time}`;
}

export function describeAction(a) {
  const d = a.detail || {};
  const o = a.outcome;
  switch (a.action) {
    case "run_scanners": return `Scanned your project and found ${d.findings ?? "some"} problems`;
    case "ingest_scan_results": return `Read existing scan results (${d.findings ?? "?"} problems)`;
    case "evaluate_policy": return o === "passed" ? "Checked the results against your safety rules: all met" : "Checked the results against your safety rules: some are not met";
    case "correlate_findings": return `Grouped related problems together (${d.groups ?? 0} groups)`;
    case "prioritize_findings": return "Ranked every problem by how risky it is";
    case "reason_with_llm": return String(a.target).startsWith("gemini") ? "Asked the AI to explain each problem and plan the fixes" : "Explained each problem using built-in guidance (AI not connected)";
    case "skip_repeated_failure": return "Skipped a fix that already failed before and flagged it for you";
    case "propose_fix": return `Wrote a fix for ${a.target}`;
    case "create_branch": return "Made a separate, safe copy of the code to work in";
    case "apply_fix": return o === "applied" ? `Applied the fix to ${a.target} on the safe copy` : `Could not apply a fix (${d.reason || "see details"})`;
    case "commit": return "Saved the changes on the safe copy";
    case "verify_fixes": return o === "verified" ? "Re-scanned: every targeted problem is gone and nothing new appeared"
      : o === "partial" ? "Re-scanned: some problems are fixed, some remain" : "Re-scanned: the fix did not pass, so it was not kept";
    case "revert_fixes": return "Threw away the changes because the re-scan did not pass";
    case "create_pull_request": return o === "ok" ? "Opened a pull request on GitHub for review" : o === "dry_run" ? "Prepared the review request (not sent to GitHub, as that is switched off)" : "Could not open a pull request";
    case "approval_requested": return "Asked a person to review the fix";
    case "await_human_approval": return "Waiting for a person to approve";
    case "approval_approved": return `${a.actor} approved the fix`;
    case "approval_rejected": return `${a.actor} decided not to approve the fix`;
    case "pull_request_merged": return "The fix was merged into the main code";
    case "run_completed": return "Finished";
    case "run_failed": return `Stopped because of an error`;
    default: return a.action.replaceAll("_", " ");
  }
}
export function actionTone(a) {
  if (["error", "failed", "reverted", "rejected"].includes(a.outcome)) return "bad";
  if (["dry_run", "pending", "escalated"].includes(a.outcome)) return "warn";
  return "good";
}

// Turns the technical "sql-injection @ line 21: String-built SQL -> parameterised query" text into short sentences.
export function fixBullets(description) {
  return (description || "").split("; ").filter(Boolean).map((s) => {
    const m = s.match(/@ line (\d+): (.*)$/);
    const text = (m ? m[2] : s).replaceAll(" -> ", " became ");
    return { line: m ? m[1] : null, text };
  });
}

export function policySentences(policy) {
  if (!policy) return [];
  return (policy.violations || []).map((v) => {
    const m = v.message.match(/^(\d+) (\w+) finding.*maximum of (\d+)/);
    if (m) {
      const word = (SEVERITY[m[2]]?.word || m[2]).toLowerCase();
      return `${m[1]} ${word} problem${m[1] === "1" ? "" : "s"} found; your safety rules allow ${m[3]}.`;
    }
    const s = v.message.match(/^(\d+) (\w+) finding\(s\) are not allowed/);
    if (s) return `${s[1]} exposed ${s[2]}${s[1] === "1" ? "" : "s"} found; your safety rules allow none.`;
    return v.message;
  });
}

// Where is the user in the journey, and what should they do next?
export function journey(data, approvals) {
  const hasRun = !!data?.run_id;
  const proposals = data?.proposals?.length > 0;
  const v = data?.verification;
  const tested = v && (v.status === "verified" || v.status === "partial");
  const latest = approvals?.find((a) => a.run_id === data?.run_id);
  const approved = latest && ["approved", "merged"].includes(latest.status);
  const steps = [
    { key: "check", label: "Check", help: "Scan the project", done: hasRun },
    { key: "suggest", label: "Suggest fixes", help: "Write a fix for each problem", done: proposals },
    { key: "test", label: "Test on a safe copy", help: "Prove each fix works", done: !!tested },
    { key: "approve", label: "You approve", help: "A person has the final say", done: !!approved },
  ];
  const current = steps.findIndex((s) => !s.done);
  return { steps, current: current === -1 ? steps.length : current, latest };
}

export function isHistoricalMainCheck(data) {
  const ci = data?.ci;
  const oldMainPush = ci?.branch === "main" && ["push", "schedule"].includes(ci.event)
    && ci.sha && ci.latest_main_sha && ci.sha !== ci.latest_main_sha;
  const oldPullRequestBase = ci?.event === "pull_request"
    && (ci.base_branch || "main") === "main"
    && (ci.base_sha || ci.latest_main_sha) && ci.latest_main_sha
    && (ci.base_sha || ci.latest_main_sha) !== ci.latest_main_sha;
  return Boolean(oldMainPush || oldPullRequestBase);
}

export function nextStep(data, approvals) {
  const total = data?.summary?.total || 0;
  const { latest } = journey(data, approvals);
  const v = data?.verification;
  if (!data?.run_id) return { id: "first", title: "Run your first check", body: "The assistant will scan your project for security problems and explain each one in plain language. Nothing in your code changes.", button: "Check my project", action: "run", mode: "observe" };
  if (total === 0) return { id: "clean", title: "Nothing to do right now", body: "The last check found no problems. Run it again after you change your code.", button: "Check again", action: "run", mode: "observe" };
  if (isHistoricalMainCheck(data)) return { id: "historical-ci", title: "This check is based on older main code", body: "Main has advanced since this check was created. Re-run the GitHub check against current main before requesting fixes.", button: "Open GitHub checks", action: "go", to: "github" };
  if (data?.ci && data.autonomy === "observe" && !data.proposals?.length) return { id: "suggest-ci", title: "Review the findings before asking for fixes", body: "The GitHub check has been analysed. When you are ready, ask the assistant to suggest fixes for this exact checked commit.", button: "Suggest fixes", action: "run", mode: "propose" };
  if (v && v.status === "failed") return { id: "failed", title: "The fixes did not pass the re-check", body: "The assistant undid its changes to stay safe. The problems below need a person to look at them.", button: "See the problems", action: "go", to: "problems" };
  if (latest?.status === "pending") return { id: "approve", title: "Your approval is needed", body: "The fixes were tested on a safe copy and every one worked. Review what changed, then approve or decline.", button: "Review the fixes", action: "go", to: "fixes" };
  if (latest?.status === "approved") return data?.ci?.source_snapshot && !data?.pull_request?.url
    ? { id: "approved-snapshot", title: "Your tested fixes are ready for a GitHub review", body: "The previous safe-copy run did not send a branch. Re-run it to publish the verified changes as a pull request.", button: "Create GitHub pull request", action: "run", mode: "remediate" }
    : { id: "merge", title: "Approved. The last step is merging", body: "You approved the fixes. Merging puts them into your main code; it is switched off unless you enabled it on the server.", button: "See merge options", action: "go", to: "fixes" };
  if (v?.status === "verified" && data?.ci?.source_snapshot && !data?.pull_request?.url)
    return { id: "tested-snapshot", title: "The safe-copy test passed", body: "The fixes passed on the exact checked commit. Send them to GitHub as a pull request for review.", button: "Create GitHub pull request", action: "run", mode: "remediate" };
  if (latest?.status === "merged") return { id: "done", title: "The fixes are in your code", body: "Run a new check to confirm everything is clean.", button: "Check again", action: "run", mode: "observe" };
  const rem = data?.remediation;
  if (rem && !v && ["not_a_repo", "could_not_start", "nothing_applied"].includes(rem.status))
    return { id: "rem-problem", title: "The safe-copy test could not run", body: rem.notes[0] || "The fixes could not be applied to a separate copy.", button: "See why", action: "go", to: "fixes" };
  if (v?.status === "skipped") return { id: "unverified", title: "The fixes could not be re-checked", body: "They are saved on a safe copy, but the scanners could not confirm they work, so nobody can approve them yet. Run the test again.", button: "Test the fixes again", action: "run", mode: "remediate" };
  if (data.proposals?.length && !v) return { id: "test", title: "Test the fixes on a safe copy", body: "The assistant wrote fixes but has not tried them yet. It can apply them to a separate copy, re-scan, and prove they work.", button: "Test the fixes", action: "run", mode: "remediate" };
  if (v?.status === "partial") return { id: "partial", title: "Some fixes worked, some did not", body: "Look at what is left; a few problems need a person.", button: "See the fixes", action: "go", to: "fixes" };
  if (data?.ci && !data.proposals?.length) return { id: "ci-manual", title: "Review the GitHub problems", body: "No safe automatic fixes were prepared for these findings. Open Problems to review why each one needs a person.", button: "See the problems", action: "go", to: "problems" };
  return { id: "suggest", title: "Let the assistant suggest fixes", body: "It can write a fix for most problems. This only shows you the suggestions; nothing changes.", button: "Suggest fixes", action: "run", mode: "propose" };
}

export function headline(data, approvals) {
  if (!data?.run_id) return { lead: "Let's find out how safe your project is.", sub: "Run a check and the assistant will explain what it finds in plain language." };
  const total = data.summary?.total || 0;
  const by = data.summary?.by_severity || {};
  const serious = (by.critical || 0) + (by.high || 0);
  if (!total) return { lead: "No security problems were found.", sub: "Your project passed every check that ran." };
  const v = data.verification;
  const { latest } = journey(data, approvals);
  const lead = `The last check found ${total} problem${total === 1 ? "" : "s"}, ${serious} of them serious.`;
  let sub;
  if (latest?.status === "merged") sub = "The fixes have been merged into your code.";
  else if (latest?.status === "approved" && data?.ci?.source_snapshot && !data?.pull_request?.url) sub = `You approved ${v?.resolved?.length || 0} tested fixes in this app. Re-run the safe-copy step to send them as a GitHub pull request.`;
  else if (latest?.status === "approved") sub = `You approved the fixes for ${v?.resolved?.length || 0} problems. They are ready to merge.`;
  else if (v?.status === "verified" || v?.status === "partial") sub = `The assistant fixed ${v.resolved.length} on a safe copy and re-checked them. ${latest?.status === "pending" ? "They are waiting for your approval." : ""}`;
  else if (v?.status === "failed") sub = "The assistant tried to fix some, but the re-check failed, so it undid its changes.";
  else if (data.proposals?.length) sub = `The assistant has written fixes for ${new Set(data.proposals.flatMap((p) => p.finding_ids)).size} of them. They have not been tested yet.`;
  else sub = "Nothing has been fixed yet.";
  const left = data.human_actions?.length;
  if (left) sub += ` ${left} ${left === 1 ? "needs" : "need"} a person.`;
  return { lead, sub: sub.trim() };
}
