import React, { useState } from "react";
import { agent } from "../api.js";
import { Diff, Disclosure, Empty, Notice, Tag } from "../ui.jsx";
import { describeFinding, fixBullets, formatWhen, isHistoricalMainCheck, journey, shortFile } from "../plain.js";

export default function Fixes({ data, approvals, status, approver, setApprover, reload, openRun, go }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);
  const proposals = data?.proposals || [];
  const v = data?.verification;
  const pr = data?.pull_request;
  const { latest } = journey(data, approvals);
  const historical = isHistoricalMainCheck(data);
  const byId = Object.fromEntries((data?.findings || []).map((f) => [f.id, f]));

  const act = async (fn, ok) => {
    setBusy(true); setMessage(null);
    try { await fn(); setMessage({ tone: "good", text: ok }); await reload(); }
    catch (e) { setMessage({ tone: "bad", text: e.message }); }
    finally { setBusy(false); }
  };

  if (!proposals.length) return (
    <div className="page">
      <header className="page-head"><h1>Fixes</h1><p>Where you review what the assistant changed and give the final yes or no.</p></header>
      {historical && <Notice tone="info">This check is based on older main code. Review it as history; use a check based on current main before suggesting, approving, testing, or merging fixes.</Notice>}
      {data?.remediation?.status === "no_fixes"
        ? <Empty title="Nothing the assistant can fix on its own" action={<button className="btn ghost" onClick={() => go("problems")}>See the problems</button>}>
            The assistant looked at every problem and none has a safe automatic fix. Open Problems to see why for each one.</Empty>
        : data?.ci
          ? <Empty title="No safe automatic fixes were prepared" action={<button className="btn ghost" onClick={() => go("problems")}>See the problems</button>}>
              These GitHub findings were checked against their exact commit. The assistant could not make a safe fix for them, so review the problems and handle them manually.</Empty>
        : <Empty title="No fixes yet" action={<button className="btn primary" disabled={historical || status?.run_in_progress} onClick={() => openRun("propose")}>Suggest fixes</button>}>
            Ask the assistant to write fixes for the problems it found. It will only show you its suggestions; nothing changes until you approve.</Empty>}
    </div>);

  const changedFiles = new Set(proposals.map((p) => p.file)).size;
  const followups = [...new Set(proposals.flatMap((p) => p.manual_followups))];

  return (
    <div className="page">
      <header className="page-head"><h1>Fixes</h1><p>Review what the assistant changed, then give the final yes or no. Your own code is untouched until you approve and merge.</p></header>

      {historical && <Notice tone="info">This check is based on older main code. Review it as history; use a check based on current main before suggesting, approving, testing, or merging fixes.</Notice>}

      {v ? (
        <section className="outcome" aria-labelledby="out-h">
          <h2 id="out-h">{v.status === "verified" ? "Every fix passed the re-check" : v.status === "partial" ? "Some fixes passed the re-check" : v.status === "failed" ? "The fixes did not pass the re-check" : "The fixes could not be re-checked"}</h2>
          <p>{v.status === "failed" ? "The assistant undid its changes to stay safe. " : ""}{v.resolved.length} of {v.targeted} problems it tried to fix are gone{v.introduced.length ? `, but ${v.introduced.length} new ones appeared` : ", and no new problems appeared"}. The scanners were run again on the safe copy to prove it.</p>
        </section>
      ) : (data?.remediation && ["not_a_repo", "could_not_start", "nothing_applied"].includes(data.remediation.status)) ? (
        <Notice tone="bad"><strong>The safe-copy test could not run.</strong>
          <ul className="plain-list">{data.remediation.notes.map((n, i) => <li key={i}>{n}</li>)}</ul></Notice>
      ) : (
        <Notice tone="info">These fixes are only suggestions so far. Test them on a safe copy to prove they work before anyone approves them.
          {" "}<button className="linklike inline" disabled={historical || status?.run_in_progress} onClick={() => openRun("remediate")}>Test them now</button></Notice>)}
      {v && data?.remediation?.notes?.length > 0 && (
        <Notice tone={v.status === "verified" ? "info" : "bad"}><strong>Things to know</strong>
          <ul className="plain-list">{data.remediation.notes.map((n, i) => <li key={i}>{n}</li>)}</ul></Notice>)}

      {message && <Notice tone={message.tone}>{message.text}</Notice>}

      <div className="fixes-grid">
      {latest && (
        <section className="decision g-side" aria-labelledby="dec-h">
          <h2 id="dec-h">Your decision</h2>
          {latest.status === "pending" && (
            <>
              <p>Approving says you have read these changes and are happy for them to go into your main code. Merging is a separate step.</p>
              <div className="decision-row">
                <label className="field inline">Your name
                  <input value={approver} onChange={(e) => setApprover(e.target.value)} placeholder="So the record shows who decided" />
                </label>
                <button className="btn primary" disabled={historical || busy || status?.run_in_progress || approver.trim().length < 2} onClick={() => act(() => agent.decide(latest.approval_id, "approve", approver.trim(), "", data.run_id), "Approved. Your name is saved in the history.")}>Approve these fixes</button>
                <button className="btn ghost" disabled={historical || busy || status?.run_in_progress || approver.trim().length < 2} onClick={() => act(() => agent.decide(latest.approval_id, "reject", approver.trim(), "", data.run_id), "Declined. Nothing was changed.")}>Not yet</button>
              </div>
              {approver.trim().length < 2 && <p className="muted small">Enter your name to enable the buttons. The assistant is not allowed to approve for you.</p>}
            </>)}
          {latest.status === "approved" && (
            <>
              <p>Approved by <strong>{latest.approver}</strong> on {formatWhen(latest.decided_at)}.</p>
              {status?.merge_enabled && pr?.url
                ? <button className="btn primary" disabled={historical || busy || status?.run_in_progress} onClick={() => act(() => agent.merge(latest.approval_id, data.run_id), "Merged into your main code.")}>Merge into main code</button>
                : <p className="muted">{pr?.url
                  ? "Merging from here is switched off on the server (AGENT_ALLOW_MERGE). Merge it on GitHub instead."
                  : data?.ci?.source_snapshot
                    ? <>This approval is recorded only in this app; the prior run did not publish a branch. <button className="linklike inline" disabled={historical || status?.run_in_progress} onClick={() => openRun("remediate")}>Re-test and create a GitHub pull request</button>.</>
                    : "No GitHub review request exists, so there is nothing to merge from here."}</p>}
            </>)}
          {latest.status === "rejected" && <p>Declined by {latest.approver} on {formatWhen(latest.decided_at)}. Nothing was merged.</p>}
          {latest.status === "merged" && <p>Merged. {latest.approver} approved it on {formatWhen(latest.decided_at)}.</p>}
          {pr && <p className="muted small">{data?.ci?.source_snapshot
            ? pr.url
              ? <>The tested branch <code>{pr.branch}</code> is on GitHub as a pull request based on the checked commit.</>
              : <>The tested branch <code>{pr.branch}</code> is in the temporary source snapshot, not your checkout or GitHub repository.</>
            : <>The tested changes live on the branch <code>{pr.branch}</code>.{pr.dry_run ? " They have not been sent to GitHub." : ""}</>}</p>}
        </section>)}

      <section className="g-changes" aria-labelledby="chg-h">
        <h2 id="chg-h">What changed</h2>
        <p className="muted">{changedFiles} {changedFiles === 1 ? "file" : "files"} would change. Each fix is small and explained.</p>
        {proposals.map((p) => (
          <article key={p.proposal_id} className="change">
            <header><h3>{shortFile(p.file)}</h3><Tag>{p.strategy === "llm" ? "Written by the AI, check carefully" : "Safe, rule-based fix"}</Tag></header>
            <ul className="plain-list">{fixBullets(p.description).map((b, i) => <li key={i}>{b.line ? <span className="muted">Line {b.line}. </span> : null}{b.text}</li>)}</ul>
            <Disclosure summary="Show the code change"><Diff text={p.diff} /></Disclosure>
          </article>))}
      </section>

      {followups.length > 0 && (
        <section className="g-side" aria-labelledby="fu-h">
          <h2 id="fu-h">Before you approve, also do these</h2>
          <p className="muted">A code change can't do these for you.</p>
          <ul className="checklist">{followups.map((x, i) => <li key={i}><label><input type="checkbox" /> <span>{x}</span></label></li>)}</ul>
        </section>)}

      {data?.human_actions?.filter((h) => byId[h.finding_id]).length > 0 && (
        <section className="g-side" aria-labelledby="left-h">
          <h2 id="left-h">Not fixed by the assistant</h2>
          <ul className="plain-list">{data.human_actions.filter((h) => byId[h.finding_id]).map((h) => <li key={h.finding_id}>{describeFinding(byId[h.finding_id]).title}</li>)}</ul>
          <button className="btn ghost" onClick={() => go("problems")}>See these in Problems</button>
        </section>)}
      </div>
    </div>
  );
}
