import React, { useEffect, useState } from "react";
import { agent } from "../api.js";
import { formatWhen } from "../plain.js";
import { Empty, Notice, Severity } from "../ui.jsx";

export default function Alerts({ data }) {
  const [state, setState] = useState({ loading: true });
  useEffect(() => { agent.incidents(60).then((r) => setState({ r })).catch((e) => setState({ error: e.message })); }, [data?.run_id]);
  const { r, error, loading } = state;

  return (
    <div className="page narrow">
      <header className="page-head"><h1>Live alerts</h1><p>Unusual network activity in the last hour, matched against the security problems found in your code. An alert is a reason to look closer, not proof that something is wrong.</p></header>
      {loading && <p className="muted pad">Looking…</p>}
      {error && <Notice tone="bad">{error}</Notice>}
      {r && !r.available && <Empty title="No network data to look at yet">{r.reason === "no stored samples in this period" ? "The network monitor hasn't recorded anything in the last hour. Start it and check back in a few minutes." : r.reason}</Empty>}
      {r?.available && r.incidents.length === 0 && <Empty title="All quiet">No unusual activity in the last hour ({r.sample_count} measurements checked).</Empty>}
      {r?.available && r.incidents.map((i) => (
        <article key={i.id} className="alert-item">
          <header><Severity level={i.severity} /><h2>{i.title}</h2></header>
          <p className="muted small">{formatWhen(i.start)}{i.applications.length ? `, involving ${i.applications.join(" and ")}` : ""}.</p>
          <p>{i.hypothesis}</p>
          {i.related_findings.length > 0 && <><h3>Related problems in your code</h3><ul className="plain-list">{i.related_findings.map((f) => <li key={f.id}>{f.title}</li>)}</ul></>}
          <h3>What you can do</h3><ul className="plain-list">{i.recommended_actions.map((a, k) => <li key={k}>{a}</li>)}</ul>
        </article>))}
    </div>
  );
}
