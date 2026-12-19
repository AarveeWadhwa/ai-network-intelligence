import React, { useEffect, useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { monitor } from "../api.js";
import { Notice } from "../ui.jsx";

const MAX = 60;
const verdict = {
  latency: (v) => (v == null ? "" : v < 50 ? "Fast" : v < 150 ? "Fine" : "Slow"),
  loss: (v) => (v == null ? "" : v === 0 ? "None lost" : v < 1 ? "Barely any" : "Noticeable"),
};
const num = (v, d = 1) => (v == null ? "–" : Number(v).toFixed(d));

function Stat({ label, value, unit, note }) {
  const missing = value === "–";
  return <div className="stat"><span className="stat-label">{label}</span><span className="stat-value">{value}{!missing && <small>{unit}</small>}</span>
    <span className={`stat-note ${missing ? "off" : ""}`}>{missing ? "Not measured right now" : note || " "}</span></div>;
}

function Chart({ data, lines, label }) {
  const hasData = data.some((d) => lines.some((l) => typeof d[l.key] === "number"));
  if (!hasData) return <figure className="chart"><figcaption>{label}</figcaption><p className="muted">Nothing has been measured for this yet. It will appear here as soon as the monitor records it.</p></figure>;
  return (
    <figure className="chart">
      <figcaption>{label}</figcaption>
      <ResponsiveContainer width="100%" height={190}>
        <LineChart data={data} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--line-soft)" />
          <XAxis dataKey="t" hide />
          <YAxis stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} />
          <Tooltip contentStyle={{ background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 13 }} />
          {lines.map((l) => <Line key={l.key} type="monotone" dataKey={l.key} name={l.name} stroke={l.color} strokeWidth={2} dot={false} isAnimationActive={false} />)}
        </LineChart>
      </ResponsiveContainer>
      <div className="key">{lines.map((l) => <span key={l.key}><i style={{ background: l.color }} />{l.name}</span>)}</div>
    </figure>
  );
}

export default function Network() {
  const [points, setPoints] = useState([]);
  const [offline, setOffline] = useState(false);
  const [period, setPeriod] = useState(60);
  const [report, setReport] = useState({ busy: false, note: null, tone: "info" });

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const m = await monitor.metrics();
        if (!alive) return;
        setOffline(false);
        if (m) setPoints((p) => [...p, { t: Date.now(), down: m.download_speed_mbps, up: m.upload_speed_mbps, latency: m.latency_ms, loss: m.packet_loss_percent }].slice(-MAX));
      } catch { if (alive) setOffline(true); }
    };
    tick();
    const t = setInterval(tick, 2000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  const [apps, setApps] = useState(null);
  useEffect(() => {
    let alive = true;
    const load = () => monitor.applications().then((a) => alive && setApps(Array.isArray(a) ? a : [])).catch(() => alive && setApps(null));
    load();
    const t = setInterval(load, 4000);
    return () => { alive = false; clearInterval(t); };
  }, []);
  const topApps = (apps || []).map((a) => ({ name: a.application || "Other", rate: ((a.download_bytes_per_second || 0) + (a.upload_bytes_per_second || 0)) / 1024, down: (a.download_bytes_per_second || 0) / 1024, up: (a.upload_bytes_per_second || 0) / 1024 }))
    .filter((a) => a.rate > 0.05).sort((a, b) => b.rate - a.rate).slice(0, 7);
  const maxRate = Math.max(1, ...topApps.map((a) => a.rate));
  const last = points[points.length - 1] || {};
  const makeReport = async () => {
    setReport({ busy: true, note: null, tone: "info" });
    try {
      const { blob, aiStatus } = await monitor.generateReport(Number(period));
      const url = URL.createObjectURL(blob);
      Object.assign(document.createElement("a"), { href: url, download: `network-report-${new Date().toISOString().slice(0, 10)}.pdf` }).click();
      URL.revokeObjectURL(url);
      const aiGenerated = ["generated", "success", "ok"].includes(aiStatus);
      setReport({ busy: false, tone: "good", note: aiGenerated ? "Your report was downloaded with an AI-generated summary." : "Your report was downloaded with a rule-based summary because hosted AI generation was unavailable." });
    } catch (e) { setReport({ busy: false, tone: "bad", note: `The report could not be made: ${e.message}` }); }
  };

  return (
    <div className="page">
      <header className="page-head"><h1>Network</h1><p>How your internet connection is doing right now, updated every two seconds. Unusual moments are flagged for you under Live alerts.</p></header>
      {offline && <Notice tone="bad"><strong>Can't reach the network monitor.</strong> Start it from the <code>backend</code> folder with <code>uvicorn app.main:app --port 8000</code>.</Notice>}
      <Notice tone="info">
        <strong>Hosted demo limitation:</strong> this deployed site analyzes the hosting server, not the live network of visitors or users. Browsers cannot safely read another device's network traffic or process usage. GitHub is deliberately disconnected to prevent unauthorized actions. To analyze your own computer in real time, download this repository and run the local version on your machine.
      </Notice>
      <div className="stats">
        <Stat label="Download speed" value={num(last.down)} unit=" Mbps" />
        <Stat label="Upload speed" value={num(last.up)} unit=" Mbps" />
        <Stat label="Response delay" value={num(last.latency, 0)} unit=" ms" note={verdict.latency(last.latency)} />
        <Stat label="Data lost on the way" value={num(last.loss)} unit="%" note={verdict.loss(last.loss)} />
      </div>
      {points.length < 2 ? <p className="muted pad">{offline ? "" : "Collecting the first measurements…"}</p> : (
        <div className="charts">
          <Chart data={points} label="Speed (Mbps)" lines={[{ key: "down", name: "Download", color: "var(--accent)" }, { key: "up", name: "Upload", color: "var(--worth)" }]} />
          <Chart data={points} label="Delay (ms) and lost data (%)" lines={[{ key: "latency", name: "Delay", color: "var(--important)" }, { key: "loss", name: "Lost data", color: "var(--urgent)" }]} />
        </div>)}
      <section aria-labelledby="apps-h">
        <h2 id="apps-h">Which programs are using the network</h2>
        {topApps.length === 0 ? (
          <p className="muted">{apps === null ? "Per-program traffic is not available right now." : "No program is sending or receiving much at the moment. (This view needs macOS; on other systems the overall numbers above still work.)"}</p>
        ) : (
          <ul className="bars apps">{topApps.map((a) => (
            <li key={a.name}><span>{a.name}</span>
              <div title={`Download ${a.down.toFixed(1)} KB/s, upload ${a.up.toFixed(1)} KB/s`}><i style={{ width: `${(a.down / maxRate) * 100}%` }} /><i className="up" style={{ width: `${(a.up / maxRate) * 100}%` }} /></div>
              <b>{a.rate.toFixed(1)} KB/s</b></li>))}</ul>)}
        {topApps.length > 0 && <div className="key"><span><i style={{ background: "var(--accent)" }} />Download</span><span><i style={{ background: "var(--worth)" }} />Upload</span></div>}
      </section>
      <section className="report" aria-labelledby="rep-h">
        <div><h2 id="rep-h">Get a written report</h2><p>A PDF that explains what happened on your network and flags anything unusual. Choose how far back it should look.</p></div>
        <div className="report-controls">
          <label className="field inline">Look back
            <select value={period} onChange={(e) => setPeriod(e.target.value)}>
              <option value={15}>15 minutes</option><option value={60}>1 hour</option><option value={360}>6 hours</option><option value={1440}>24 hours</option></select></label>
          <button className="btn primary" disabled={report.busy || offline} onClick={makeReport}>{report.busy ? "Writing the report…" : "Download PDF report"}</button>
        </div>
        {report.note && <Notice tone={report.tone}>{report.note}</Notice>}
      </section>
    </div>
  );
}
