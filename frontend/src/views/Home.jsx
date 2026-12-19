import React from "react";
import { Disclosure } from "../ui.jsx";
import { SEVERITY, SEVERITY_ORDER, describeFinding, headline, isHistoricalMainCheck, journey, nextStep, plainReason, policySentences } from "../plain.js";

export default function Home({ data, approvals, status, go, openRun, setFilter }) {
  const head = headline(data, approvals);
  const step = nextStep(data, approvals);
  const { steps, current } = journey(data, approvals);
  const by = data?.summary?.by_severity || {};
  const total = data?.summary?.total || 0;
  const byId = Object.fromEntries((data?.findings || []).map((f) => [f.id, f]));
  const waiting = (data?.human_actions || []).filter((h) => byId[h.finding_id]);
  const gate = data?.policy;
  const act = () => (step.action === "run" ? openRun(step.mode) : go(step.to));
  const seeSeverity = (s) => { setFilter(s); go("problems"); };

  return (
    <div className="page">
      <header className="hero">
        <h1 className="hero-lead">{head.lead}</h1>
        <p className="hero-sub">{head.sub}</p>
      </header>

      <section className="next" aria-labelledby="next-h">
        <div>
          <h2 id="next-h">{step.title}</h2>
          <p>{step.body}</p>
        </div>
        <button className="btn primary big" disabled={status?.run_in_progress} onClick={act}>{status?.run_in_progress ? "Analysis in progress…" : step.button}</button>
      </section>

      <ol className="journey" aria-label="Progress">
        {steps.map((s, i) => (
          <li key={s.key} className={i < current ? "done" : i === current ? "now" : ""} aria-current={i === current ? "step" : undefined}>
            <span className="j-mark">{i < current ? <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5" /></svg> : i + 1}</span>
            <span><strong>{s.label}</strong><small>{s.help}</small></span>
          </li>))}
      </ol>

      {data?.ci && (
        <p className="muted small">These results come from a GitHub check of commit {String(data.ci.sha || "").slice(0, 7)} on {data.ci.branch}.
          {data.ci.source_snapshot
            ? " Fix suggestions and safe-copy tests use the exact checked commit; they do not change your local files. A passing test can be sent to GitHub as a pull request for review."
            : data.ci.matches_local === false && " Your local code is at a different commit, so suggested fixes are based on your local files."}</p>)}

      {isHistoricalMainCheck(data) && <p className="muted small">This check is based on older main code. Its findings remain in history, but fixes must be based on a check run against current main.</p>}

      {(data?.excluded?.policy_paths > 0 || data?.excluded?.git_ignored > 0) && (
        <p className="muted small">Left out of this list: {data.excluded.policy_paths > 0 ? `${data.excluded.policy_paths} in intentionally vulnerable test code (set in security-policy.json)` : ""}
          {data.excluded.policy_paths > 0 && data.excluded.git_ignored > 0 ? " and " : ""}
          {data.excluded.git_ignored > 0 ? `${data.excluded.git_ignored} in files git ignores, such as a local .env` : ""}.</p>)}

      {total > 0 && (
        <div className="two">
          <section aria-labelledby="found-h">
            <h2 id="found-h">What was found</h2>
            <div className="sevbar" role="img" aria-label={SEVERITY_ORDER.map((s) => `${by[s] || 0} ${SEVERITY[s].word}`).join(", ")}>
              {SEVERITY_ORDER.filter((s) => by[s]).map((s) => <span key={s} className={`seg sev-bg-${s}`} style={{ flexGrow: by[s] }} />)}
            </div>
            <ul className="legend">
              {SEVERITY_ORDER.filter((s) => by[s]).map((s) => (
                <li key={s}><button className="linklike" onClick={() => seeSeverity(s)}>
                  <span className={`sev sev-${s}`}><i /></span><strong>{by[s]}</strong> {SEVERITY[s].word.toLowerCase()}<small>{SEVERITY[s].blurb}</small></button></li>))}
            </ul>
          </section>
          <section aria-labelledby="gate-h">
            <h2 id="gate-h">Is it safe to release?</h2>
            {gate?.passed
              ? <p className="verdict good">Yes. Your project meets every safety rule you set.</p>
              : <><p className="verdict bad">Not yet. These safety rules are not met:</p>
                <ul className="plain-list">{policySentences(gate).map((s, i) => <li key={i}>{s}</li>)}</ul></>}
            <p className="muted small">The rules live in <code>security-policy.json</code>, so you can change how strict they are.</p>
          </section>
        </div>)}

      {waiting.length > 0 && (
        <section className="waiting" aria-labelledby="wait-h">
          <h2 id="wait-h">Only you can handle these</h2>
          <p className="muted">The assistant won't guess on these. Open one to see why.</p>
          <ul className="rows">
            {waiting.slice(0, 5).map((h) => (
              <li key={h.finding_id}><button className="row" onClick={() => { setFilter("all"); window.location.hash = "#/problems"; setTimeout(() => window.dispatchEvent(new CustomEvent("open-finding", { detail: h.finding_id })), 50); }}>
                <span className="row-main"><strong>{describeFinding(byId[h.finding_id]).title}</strong><span className="muted">{plainReason(h.reason)}</span></span>
              </button></li>))}
          </ul>
        </section>)}

      <Disclosure summary="How does this work?" open={!data?.run_id}>
        <p>The assistant looks for security problems the way a careful reviewer would, then helps you deal with them. It works in four steps, and you can stop after any of them.</p>
        <ol className="plain-list">
          <li><strong>Check.</strong> Three scanners read your code, your saved passwords and your add-on libraries.</li>
          <li><strong>Suggest fixes.</strong> For each problem it can handle, it writes a small, specific fix and explains it.</li>
          <li><strong>Test on a safe copy.</strong> The fixes are applied to a separate copy of your code and the scanners run again. A fix only counts if the problem is really gone.</li>
          <li><strong>You approve.</strong> Nothing reaches your main code without a named person saying yes. The assistant cannot approve its own work.</li>
        </ol>
      </Disclosure>
    </div>
  );
}
