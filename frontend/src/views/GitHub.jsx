import React, { useCallback, useEffect, useState } from "react";
import { agent } from "../api.js";
import { STAGES, formatWhen, runWord, seconds } from "../plain.js";
import { Empty, Notice, Tag } from "../ui.jsx";

const STATE = { success: "good", failure: "bad", in_progress: "warn", queued: "warn", cancelled: "plain", skipped: "plain" };

function Board({ jobs }) {
  const [open, setOpen] = useState(null);
  const current = jobs.find((j) => j.id === open);
  return (
    <div>
      <ol className="pipeline" aria-label="Pipeline stages">
        {jobs.map((j) => {
          const stage = STAGES[j.name] || { label: j.name, help: "" };
          const key = j.status === "completed" ? j.conclusion : j.status;
          const word = runWord({ status: j.status, conclusion: j.conclusion }).word;
          return (
            <li key={j.id} className={`stage s-${STATE[key] || "plain"} ${open === j.id ? "open" : ""}`}>
              <button onClick={() => setOpen(open === j.id ? null : j.id)} aria-expanded={open === j.id}>
                <span className="stage-dot" aria-hidden="true" />
                <strong>{stage.label}</strong>
                <span className="stage-word">{word}{seconds(j.started_at, j.completed_at) ? `, ${seconds(j.started_at, j.completed_at)}` : ""}</span>
              </button>
            </li>);
        })}
      </ol>
      {current && (
        <div className="stage-detail">
          <p>{(STAGES[current.name] || {}).help}</p>
          <ul className="steps">{current.steps.map((s, i) => <li key={i} className={`st-${STATE[s.conclusion || s.status] || "plain"}`}>{s.name}</li>)}</ul>
          {current.url && <a href={current.url} target="_blank" rel="noreferrer">Open this stage on GitHub</a>}
        </div>)}
    </div>
  );
}

export default function GitHub({ go, reload }) {
  const [status, setStatus] = useState(null);
  const [selected, setSelected] = useState(null);
  const [jobs, setJobs] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);

  const load = useCallback(() => agent.ciStatus().then((s) => { setStatus(s); setSelected((cur) => cur || s.runs?.[0]?.id || null); }).catch((e) => setStatus({ error: e.message, runs: [] })), []);
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [load]);
  useEffect(() => {
    if (!selected || !status?.configured) return;
    setJobs(null);
    agent.ciJobs(selected).then((r) => setJobs(r.jobs)).catch(() => setJobs([]));
  }, [selected, status?.configured]);

  const analyse = async (runId) => {
    setBusy(true); setMessage(null);
    try { await agent.ciImport({ run_id: runId || null, autonomy: "propose" }); await reload(); go("home"); }
    catch (e) { setMessage({ tone: "bad", text: e.message }); } finally { setBusy(false); }
  };

  return (
    <div className="page">
      <header className="page-head"><h1>GitHub</h1><p>Every push and pull request is checked automatically on GitHub. Bring the latest results here to see them explained, charted and turned into fixes.</p></header>

      {!status ? <p className="muted pad">Connecting…</p> : !status.configured ? (
        <section className="setup" aria-labelledby="set-h">
          <h2 id="set-h">Connect your repository</h2>
          <p>GitHub runs the checks; this assistant reads the results. It needs read-only access to your repository's check results.</p>
          <ol className="plain-list">
            <li>Push this project to a GitHub repository. The checks start by themselves.</li>
            <li>On GitHub open Settings, Developer settings, Fine-grained tokens. Create a token for <strong>only this repository</strong> with one permission: <strong>Actions: Read-only</strong>.</li>
            <li>Add these two lines to <code>backend/.env</code> and restart the assistant:
              <pre className="code">{`GITHUB_TOKEN=your-token-here\nGITHUB_REPOSITORY=your-account/your-repository`}</pre></li>
          </ol>
          <p className="muted small">{status.has_token ? "A token is set, but the repository name is missing or malformed." : "No token is set yet."} The token is never shown in the browser and is never sent anywhere except GitHub.</p>
        </section>
      ) : (
        <>
          {status.error && <Notice tone="bad">{status.error}</Notice>}
          <section aria-labelledby="runs-h">
            <div className="section-head">
              <div><h2 id="runs-h">Automatic checks</h2><p className="muted">{status.repository}</p></div>
              <button className="btn primary" disabled={busy || !status.runs?.some((r) => r.status === "completed")} onClick={() => analyse(null)}>{busy ? "Importing…" : "Analyse the latest check"}</button>
            </div>
            {message && <Notice tone={message.tone}>{message.text}</Notice>}
            {status.runs.length === 0 ? <Empty title="No checks have run yet">Push a commit to GitHub. The workflow “AI DevSecOps Agent Pipeline” starts automatically.</Empty> : (
              <ul className="rows">
                {status.runs.map((r) => {
                  const w = runWord(r);
                  return (
                    <li key={r.id}>
                      <div className={`row run-row ${selected === r.id ? "picked" : ""}`}>
                        <button className="row-main-btn" onClick={() => setSelected(r.id)}>
                          <Tag tone={w.tone}>{w.word}</Tag>
                          <span className="row-main"><strong>{r.title || "Check"}</strong><span className="muted">{r.event === "pull_request" ? "Pull request" : "Push"} on {r.branch}, commit {(r.sha || "").slice(0, 7)}, {formatWhen(r.created_at)}</span></span>
                        </button>
                        <button className="btn ghost" disabled={busy || r.status !== "completed"} onClick={() => analyse(r.id)}>Analyse</button>
                      </div>
                    </li>);
                })}
              </ul>)}
          </section>
          {selected && (
            <section aria-labelledby="pipe-h">
              <h2 id="pipe-h">The pipeline for this check</h2>
              <p className="muted">Each stage is a separate safety test. Select one to see what it does.</p>
              {jobs === null ? <p className="muted pad">Loading stages…</p> : jobs.length === 0 ? <p className="muted">GitHub has not reported any stages yet.</p> : <Board jobs={jobs} />}
            </section>)}
        </>)}
    </div>
  );
}
