// Thin API client. The agent token lives only in memory (never persisted) and is sent only on state-changing calls.
// In the packaged build the agent service serves the dashboard itself (VITE_AGENT_BASE="") and proxies the monitor.
const AGENT = import.meta.env.VITE_AGENT_BASE ?? (import.meta.env.DEV ? "/agent-api" : "");
const MONITOR = import.meta.env.VITE_MONITOR_BASE ?? "/monitor-api";
let agentToken = "";
export const setAgentToken = (t) => { agentToken = t; };

async function request(base, path, { method = "GET", body, auth = false, blob = false } = {}) {
  const headers = {};
  if (body) headers["Content-Type"] = "application/json";
  if (auth) headers["X-Agent-Token"] = agentToken;
  const res = await fetch(`${base}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch { /* non-JSON error body */ }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return blob ? res : res.json();
}

export const agent = {
  status: () => request(AGENT, "/api/agent/status"),
  findings: () => request(AGENT, "/api/findings"),
  runs: () => request(AGENT, "/api/agent/runs"),
  run: (id) => request(AGENT, `/api/agent/runs/${id}`),
  actions: (runId) => request(AGENT, `/api/actions${runId ? `?run_id=${runId}` : ""}`),
  approvals: () => request(AGENT, "/api/approvals"),
  incidents: (minutes = 60) => request(AGENT, `/api/runtime/incidents?period_minutes=${minutes}`),
  startRun: (options) => request(AGENT, "/api/agent/runs", { method: "POST", body: options, auth: true }),
  decide: (id, decision, approver, comment, runId) =>
    request(AGENT, `/api/approvals/${id}/decision`, { method: "POST", auth: true, body: { decision, approver, comment, run_id: runId } }),
  trends: () => request(AGENT, "/api/trends"),
  programCaps: () => request(AGENT, "/api/programs/capabilities"),
  programs: () => request(AGENT, "/api/programs"),
  program: (id) => request(AGENT, `/api/programs/${id}`),
  submitProgram: (body) => request(AGENT, "/api/programs", { method: "POST", body, auth: true }),
  ciStatus: () => request(AGENT, "/api/ci/status"),
  ciJobs: (runId) => request(AGENT, `/api/ci/runs/${runId}/jobs`),
  ciImport: (body) => request(AGENT, "/api/ci/import", { method: "POST", body, auth: true }),
  ciSuggestFixes: (runId) => request(AGENT, "/api/ci/suggest-fixes", { method: "POST", body: { run_id: runId }, auth: true }),
  ciTestFixes: (runId) => request(AGENT, "/api/ci/test-fixes", { method: "POST", body: { run_id: runId }, auth: true }),
  merge: (id, runId) => request(AGENT, `/api/approvals/${id}/merge`, { method: "POST", body: { run_id: runId }, auth: true }),
};

export const monitor = {
  applications: () => request(MONITOR, "/api/network/applications"),
  metrics: () => request(MONITOR, "/api/network/metrics"),
  reportStatus: () => request(MONITOR, "/api/reports/status"),
  generateReport: async (periodMinutes) => {
    const res = await request(MONITOR, "/api/reports/generate", { method: "POST", body: { period_minutes: periodMinutes }, blob: true });
    return { blob: await res.blob(), aiStatus: res.headers.get("X-Report-AI-Status"), anomalies: res.headers.get("X-Report-Anomaly-Count") };
  },
};
