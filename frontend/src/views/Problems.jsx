import React, { useEffect, useMemo, useState } from "react";
import { Diff, Disclosure, Drawer, Empty, Severity, Tag } from "../ui.jsx";
import { FIX_WORDS, SEVERITY, SEVERITY_ORDER, describeFinding, fixBullets, plainReason, whereText } from "../plain.js";

const PRIORITY = { P0: "Top priority", P1: "High priority", P2: "Normal priority", P3: "Low priority" };

export default function Problems({ data, filter, setFilter, openRun }) {
  const [query, setQuery] = useState("");
  const [openId, setOpenId] = useState(null);
  const items = data?.findings || [];

  useEffect(() => {
    const h = (e) => setOpenId(e.detail);
    window.addEventListener("open-finding", h);
    return () => window.removeEventListener("open-finding", h);
  }, []);

  const rows = useMemo(() => items.filter((f) => {
    if (filter !== "all" && f.severity !== filter) return false;
    const d = describeFinding(f);
    return !query || `${d.title} ${f.file || ""} ${f.rule_id}`.toLowerCase().includes(query.toLowerCase());
  }), [items, filter, query]);
  const counts = data?.summary?.by_severity || {};
  const open = items.find((f) => f.id === openId);
  const proposal = open && (data.proposals || []).find((p) => p.finding_ids.includes(open.id));

  if (!items.length) return (
    <div className="page"><PageTitle /><Empty title="No problems to show" action={<button className="btn primary" onClick={() => openRun("observe")}>Check my project</button>}>
      Either nothing has been checked yet, or the last check found nothing wrong.</Empty></div>);

  return (
    <div className="page">
      <PageTitle />
      <div className="toolbar">
        <div className="chips" role="group" aria-label="Show problems by importance">
          <button className={`chip ${filter === "all" ? "on" : ""}`} onClick={() => setFilter("all")}>All <b>{items.length}</b></button>
          {SEVERITY_ORDER.filter((s) => counts[s]).map((s) => (
            <button key={s} className={`chip ${filter === s ? "on" : ""}`} onClick={() => setFilter(s)}>{SEVERITY[s].word} <b>{counts[s]}</b></button>))}
        </div>
        <input className="search" type="search" placeholder="Search problems or files" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search problems" />
      </div>

      {rows.length === 0 ? <p className="muted pad">Nothing matches that filter.</p> : (
        <ul className="rows">
          {rows.map((f) => {
            const d = describeFinding(f);
            const fix = FIX_WORDS[f.remediation?.fix_strategy];
            return (
              <li key={f.id}>
                <button className="row" onClick={() => setOpenId(f.id)}>
                  <Severity level={f.severity} />
                  <span className="row-main"><strong>{d.title}</strong><span className="muted">In {whereText(f)}</span></span>
                  {fix && <Tag tone={fix.tone}>{fix.word}</Tag>}
                </button>
              </li>);
          })}
        </ul>)}

      {open && (() => {
        const d = describeFinding(open);
        const r = open.remediation;
        return (
          <Drawer title={d.title} onClose={() => setOpenId(null)}>
            <div className="drawer-body">
              <div className="drawer-meta"><Severity level={open.severity} /><span className="muted">{PRIORITY[open.priority] || ""}</span></div>
              <h2>{d.title}</h2>
              <p className="muted small">In {whereText(open)}</p>
              <h3>In plain words</h3><p>{d.plain}</p>
              {r && <><h3>Why it matters</h3><p>{r.risk}</p>
                <h3>How it gets fixed</h3><p>{r.recommendation}</p>
                <p className="muted small">{r.source === "gemini" ? "Explained by the AI assistant." : "Explained using built-in guidance."}{" "}
                  {FIX_WORDS[r.fix_strategy] && <Tag tone={FIX_WORDS[r.fix_strategy].tone}>{FIX_WORDS[r.fix_strategy].word}</Tag>}</p></>}
              {proposal && (
                <section className="proposal">
                  <h3>The assistant's fix</h3>
                  <ul className="plain-list">{fixBullets(proposal.description).map((b, i) => <li key={i}>{b.line ? `Line ${b.line}: ` : ""}{b.text}</li>)}</ul>
                  <Disclosure summary="Show the code change"><Diff text={proposal.diff} /></Disclosure>
                </section>)}
              {!proposal && (() => {
                const why = (data.human_actions || []).find((h) => h.finding_id === open.id);
                return why ? <section className="why-not"><h3>Why the assistant did not fix this</h3><p>{plainReason(why.reason)}</p></section> : null;
              })()}
              {data.review_notes?.[open.id] && <p className="muted small">The AI suggests extra care when reviewing this fix: {data.review_notes[open.id]}</p>}
              {open.snippet && <Disclosure summary="Show the flagged code"><pre className="code">{open.snippet}</pre></Disclosure>}
              <Disclosure summary="Why is this ranked here?">
                <ul className="plain-list">{open.score_factors.map((x, i) => <li key={i}>{x}</li>)}</ul>
                <p className="muted small">Found by {open.tool}. Rule: {open.rule_id.split(".").slice(-1)[0]}{open.cwe?.length ? `. Weakness type: ${open.cwe[0].split(":")[0]}` : ""}.</p>
              </Disclosure>
            </div>
          </Drawer>);
      })()}
    </div>
  );
}

function PageTitle() {
  return <header className="page-head"><h1>Problems</h1><p>Every security problem the last check found, most important first. Select one to see what it means in plain words.</p></header>;
}
