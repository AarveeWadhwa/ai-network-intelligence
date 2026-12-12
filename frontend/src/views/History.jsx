import React, { useEffect, useState } from "react";
import { agent } from "../api.js";
import { AUTONOMY, actionTone, describeAction, formatWhen } from "../plain.js";
import { Empty } from "../ui.jsx";

const STATUS = { completed: "Finished", running: "Running", failed: "Stopped with an error" };

export default function History({ runs }) {
  const [runId, setRunId] = useState(null);
  const [actions, setActions] = useState([]);
  useEffect(() => { if (!runId && runs[0]) setRunId(runs[0].run_id); }, [runs, runId]);
  useEffect(() => { if (runId) agent.actions(runId).then(setActions).catch(() => setActions([])); }, [runId, runs]);

  return (
    <div className="page">
      <header className="page-head"><h1>History</h1><p>A record of everything the assistant did, in order. Nothing happens in secret, and people's decisions are recorded here too.</p></header>
      {!runs.length ? <Empty title="The assistant hasn't done anything yet">Once you run a check, every step will be listed here.</Empty> : (
        <div className="history">
          <ul className="run-list" aria-label="Past checks">
            {runs.map((r) => (
              <li key={r.run_id}><button className={`run ${runId === r.run_id ? "on" : ""}`} onClick={() => setRunId(r.run_id)}>
                <strong>{formatWhen(r.started_at)}</strong>
                <span>{AUTONOMY[r.autonomy]?.label || r.autonomy}</span>
                <span className={`state ${r.status}`}>{STATUS[r.status] || r.status}</span>
              </button></li>))}
          </ul>
          <ol className="timeline" aria-label="Steps taken">
            {actions.map((a) => (
              <li key={a.id} className={actionTone(a)}>
                <p>{describeAction(a)}</p>
                <small>{a.actor === "agent" ? "Assistant" : a.actor}, {new Date(a.ts).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" })}</small>
              </li>))}
          </ol>
        </div>)}
    </div>
  );
}
