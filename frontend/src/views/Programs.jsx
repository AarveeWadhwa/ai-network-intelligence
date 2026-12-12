import React, { useCallback, useEffect, useRef, useState } from "react";
import { Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { agent } from "../api.js";
import { EXAMPLE_PROGRAMS, VERDICT, describeFinding, formatWhen } from "../plain.js";
import { Disclosure, Empty, Notice, Severity, Tag } from "../ui.jsx";

const tip = { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 13 };

function Chart({ title, data, dataKey, color, unit, limit, limitLabel }) {
  return (
    <figure className="chart">
      <figcaption>{title}</figcaption>
      <ResponsiveContainer width="100%" height={180}>
        <AreaChart data={data} margin={{ top: 6, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--line-soft)" />
          <XAxis dataKey="t" stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} unit="s" />
          <YAxis width={62} stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} tickFormatter={(v) => `${Math.round(v)}${unit}`} domain={[0, (max) => Math.ceil(Math.max(max, limit || 0) * 1.15)]} />
          <Tooltip contentStyle={tip} formatter={(v) => [`${v}${unit}`, title]} labelFormatter={(t) => `${t}s into the run`} />
          {limit && <ReferenceLine y={limit} stroke="var(--urgent)" strokeDasharray="5 4" label={{ value: limitLabel, fill: "var(--urgent)", fontSize: 12, position: "insideTopRight" }} />}
          <Area type="monotone" dataKey={dataKey} stroke={color} fill={color} fillOpacity={0.25} strokeWidth={2} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </figure>
  );
}

function Detail({ record }) {
  const [idx, setIdx] = useState(0);
  const prog = record.programs?.[idx];
  const v = VERDICT[record.verdict?.key] || VERDICT.clean;
  const limits = prog?.limits || record.limits || {};
  const findings = (record.findings || []).filter((f) => !prog || f.metadata?.program === prog.name || !f.metadata?.program);
  return (
    <div className="stack">
      <div className={`verdict-banner v-${v.tone}`}>
        <strong>{record.verdict?.label}</strong>
        <span>{v.sentence}{record.executed ? "" : " The program was not run, only scanned."}</span>
      </div>
      {record.note && <Notice tone="info">{record.note}</Notice>}
      {record.programs?.length > 1 && (
        <label className="field inline">Program
          <select value={idx} onChange={(e) => setIdx(Number(e.target.value))}>{record.programs.map((p, i) => <option key={p.name} value={i}>{p.name}</option>)}</select></label>)}
      {prog?.samples?.length > 0 ? (
        <div className="charts">
          <Chart title="Processor use" data={prog.samples} dataKey="cpu" color="var(--important)" unit="%" limit={100} limitLabel="one full core" />
          <Chart title="Memory use" data={prog.samples} dataKey="rss_mb" color="var(--accent)" unit=" MB"
            limit={limits.memory_mb && Math.max(...prog.samples.map((x) => x.rss_mb)) >= limits.memory_mb * 0.25 ? limits.memory_mb : null} limitLabel="memory limit" />
        </div>
      ) : record.executed ? <p className="muted">The program ended before any measurements could be taken.</p> : null}
      {prog?.result && Object.keys(prog.result).length > 0 && (
        <p className="muted small">
          Ran for {prog.result.duration_s}s{prog.result.timed_out ? " and was stopped at the time limit" : ""}. Peak memory {prog.result.peak_rss_mb ?? "?"} MB, up to {prog.result.peak_procs ?? 1} process(es).
          {" "}Sandbox: {prog.backend === "docker" ? "isolated Docker container, no network" : "local process (development mode)"}.
        </p>)}
      <section>
        <h2>What was found</h2>
        {findings.length === 0 ? <p className="verdict good">Nothing unusual.</p> : (
          <ul className="rows flat">{findings.map((f) => {
            const d = describeFinding(f);
            return <li key={f.id}><div className="row static"><Severity level={f.severity} /><span className="row-main"><strong>{d.title}</strong>
              <span className="muted">{f.snippet || d.plain}</span></span><Tag>{f.tool === "sandbox" ? "Seen when run" : "Seen in code"}</Tag></div></li>;
          })}</ul>)}
      </section>
      {prog?.result?.stdout_tail || prog?.result?.stderr_tail ? (
        <Disclosure summary="Show what the program printed">
          {prog.result.stdout_tail && <pre className="code">{prog.result.stdout_tail}</pre>}
          {prog.result.stderr_tail && <pre className="code">{prog.result.stderr_tail}</pre>}
        </Disclosure>) : null}
    </div>
  );
}

export default function Programs() {
  const [caps, setCaps] = useState(null);
  const [list, setList] = useState([]);
  const [selected, setSelected] = useState(null);
  const [record, setRecord] = useState(null);
  const [form, setForm] = useState({ name: "", language: "python", code: "" });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(null);
  const fileRef = useRef(null);

  const refresh = useCallback(async () => {
    try { setList(await agent.programs()); } catch { /* service offline: the shell already shows it */ }
  }, []);
  useEffect(() => { agent.programCaps().then(setCaps).catch(() => setCaps(null)); refresh(); }, [refresh]);
  useEffect(() => { if (!selected && list[0]) setSelected(list[0].id); }, [list, selected]);
  useEffect(() => {
    if (!selected) return undefined;
    let alive = true;
    const load = () => agent.program(selected).then((r) => { if (alive) setRecord(r); }).catch(() => {});
    load();
    const t = setInterval(() => { if (list.some((l) => l.status === "running") || record?.status === "running") { load(); refresh(); } }, 2000);
    return () => { alive = false; clearInterval(t); };
  }, [selected, record?.status, list, refresh]);

  const submit = async () => {
    setBusy(true); setMessage(null);
    try {
      const r = await agent.submitProgram({ name: form.name || "program", language: form.language, code: form.code });
      setSelected(r.id); setRecord(null); await refresh();
      setMessage({ tone: "good", text: "Analysis started. It takes about half a minute." });
    } catch (e) { setMessage({ tone: "bad", text: e.message }); } finally { setBusy(false); }
  };
  const readFile = (file) => { if (!file) return; const reader = new FileReader(); reader.onload = () => setForm((f) => ({ ...f, name: f.name || file.name.replace(/\.[^.]+$/, ""), language: file.name.endsWith(".sh") ? "shell" : "python", code: String(reader.result).slice(0, 200000) })); reader.readAsText(file); };

  return (
    <div className="page">
      <header className="page-head"><h1>Programs</h1><p>Give the pipeline a program and it will read the code, then run it in a sealed test box and measure how much processor and memory it uses. Programs that behave like a resource hog, a memory bomb or a fork bomb are flagged.</p></header>

      {caps && (
        <section className="submit" aria-labelledby="sub-h">
          <h2 id="sub-h">Check a program</h2>
          {!caps.upload_enabled ? (
            <>
              <p>{caps.upload_note}</p>
              <ol className="plain-list">
                <li>Put your program in its own folder inside <code>submissions/</code>, for example <code>submissions/my_program/main.py</code>.</li>
                <li>Commit and push to GitHub (or open a pull request).</li>
                <li>The pipeline runs it in an isolated sandbox. Results appear here after you use <strong>Analyse the latest check</strong> on the GitHub page.</li>
              </ol>
            </>
          ) : (
            <>
              <p className="muted">{caps.reason}</p>
              <div className="examples">{EXAMPLE_PROGRAMS.map((e) => <button key={e.id} className="chip" onClick={() => setForm({ name: e.name, language: "python", code: e.code })}>{e.label}</button>)}</div>
              <div className="form-grid">
                <label className="field">Name<input value={form.name} maxLength={60} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="What should we call it?" /></label>
                <label className="field">Language<select value={form.language} onChange={(e) => setForm({ ...form, language: e.target.value })}><option value="python">Python</option><option value="shell">Shell script</option></select></label>
              </div>
              <label className="field">Program code
                <textarea className="codebox" rows={9} spellCheck={false} value={form.code} onChange={(e) => setForm({ ...form, code: e.target.value })} placeholder="Paste a program here, choose a file, or pick an example above." /></label>
              <div className="row-actions">
                <button className="btn primary" disabled={busy || !form.code.trim()} onClick={submit}>{busy ? "Starting…" : "Analyse safely"}</button>
                <button className="btn ghost" onClick={() => fileRef.current?.click()}>Choose a file</button>
                <input ref={fileRef} type="file" accept=".py,.sh,text/plain" hidden onChange={(e) => readFile(e.target.files?.[0])} />
                <span className="muted small">Your code is deleted as soon as the analysis finishes. Starting needs your access key (Settings).</span>
              </div>
            </>)}
          {message && <Notice tone={message.tone}>{message.text}</Notice>}
        </section>)}

      {list.length === 0 ? <Empty title="No programs analysed yet">Results from uploads and from GitHub checks will be listed here.</Empty> : (
        <div className="history">
          <ul className="run-list" aria-label="Analysed programs">
            {list.map((p) => {
              const v = VERDICT[p.verdict?.key];
              return <li key={p.id}><button className={`run ${selected === p.id ? "on" : ""}`} onClick={() => { setSelected(p.id); setRecord(null); }}>
                <strong>{p.name}</strong>
                <span>{p.source === "github" ? "From GitHub" : "Uploaded"}, {formatWhen(p.created_at)}</span>
                <span className={`state ${p.status === "running" ? "" : v?.tone === "bad" ? "failed" : ""}`}>{p.status === "running" ? "Analysing…" : p.status === "error" ? "Could not be analysed" : p.verdict?.label}</span>
              </button></li>;
            })}
          </ul>
          <div>{record ? (record.status === "running" ? <p className="muted pad">Analysing… the charts appear when the run finishes.</p>
            : record.status === "error" ? <Notice tone="bad">{record.error}</Notice> : <Detail record={record} />) : <p className="muted pad">Loading…</p>}</div>
        </div>)}
    </div>
  );
}
