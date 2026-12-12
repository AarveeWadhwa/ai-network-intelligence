import React, { useEffect, useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { agent } from "../api.js";
import { CATEGORY_NAMES, SCANNER_NAMES, SEVERITY, SEVERITY_ORDER, shortFile } from "../plain.js";
import { Empty } from "../ui.jsx";

const SEV_VAR = { critical: "var(--urgent)", high: "var(--important)", medium: "var(--worth)", low: "var(--minor)", info: "var(--note)" };
const TOOL_VARS = ["var(--accent)", "var(--important)", "var(--worth)", "var(--urgent)", "var(--minor)"];
const tip = { background: "var(--surface)", border: "1px solid var(--line)", borderRadius: 8, fontSize: 13 };

function Figure({ title, note, children, wide }) {
  return <figure className={`panel ${wide ? "wide" : ""}`}><figcaption><strong>{title}</strong>{note && <span>{note}</span>}</figcaption>{children}</figure>;
}

export default function Dashboard({ data, go, setFilter }) {
  const [trend, setTrend] = useState([]);
  useEffect(() => { agent.trends().then(setTrend).catch(() => setTrend([])); }, [data?.run_id]);
  const head = <header className="page-head"><h1>Dashboard</h1><p>The numbers behind the story: what was found, where it comes from, and whether things are getting better.</p></header>;
  if (!data?.run_id) return <div className="page">{head}<Empty title="No results to chart yet">Run a check from the Home page and the charts will fill in.</Empty></div>;

  const by = data.summary?.by_severity || {};
  const sev = SEVERITY_ORDER.map((k) => ({ key: k, name: SEVERITY[k].word, count: by[k] || 0 }));
  const tools = Object.entries(data.summary?.by_tool || {}).map(([k, v]) => ({ name: SCANNER_NAMES[k] || k, value: v }));
  const cats = Object.entries(data.summary?.by_category || {}).map(([k, v]) => ({ name: CATEGORY_NAMES[k] || k, value: v })).sort((a, b) => b.value - a.value);
  const maxCat = Math.max(1, ...cats.map((c) => c.value));
  const files = Object.entries((data.findings || []).reduce((acc, f) => { const k = f.file || "Running app"; acc[k] = (acc[k] || 0) + 1; return acc; }, {}))
    .sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxFile = Math.max(1, ...files.map((f) => f[1]));
  const m = data.metrics || {};
  const points = trend.map((t, i) => ({ ...t, label: `Run ${i + 1}` }));

  return (
    <div className="page">
      {head}
      <div className="kpis">
        <div><b>{data.summary?.total ?? 0}</b><span>problems found</span></div>
        <div><b className="c-urgent">{(by.critical || 0) + (by.high || 0)}</b><span>urgent or important</span></div>
        <div><b>{m.proposed_fixes ?? 0}</b><span>fixes written</span></div>
        <div><b className="c-good">{m.findings_resolved ?? 0}</b><span>fixed and proven</span></div>
        <div><b>{m.human_escalations ?? 0}</b><span>need a person</span></div>
      </div>

      <div className="charts-grid">
        <Figure title="Problems by importance" note="Click a bar to see them">
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={sev} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="var(--line-soft)" />
              <XAxis dataKey="name" stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} />
              <YAxis allowDecimals={false} stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} />
              <Tooltip contentStyle={tip} cursor={{ fill: "var(--line-soft)" }} />
              <Bar dataKey="count" name="Problems" radius={[6, 6, 0, 0]} onClick={(d) => { if (d.count) { setFilter(d.key); go("problems"); } }} cursor="pointer">
                {sev.map((s) => <Cell key={s.key} fill={SEV_VAR[s.key]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </Figure>

        <Figure title="Where the problems were found" note="By scanner">
          {tools.length ? (
            <div className="donut">
              <ResponsiveContainer width={190} height={190}>
                <PieChart><Pie data={tools} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={2} stroke="none">
                  {tools.map((t, i) => <Cell key={t.name} fill={TOOL_VARS[i % TOOL_VARS.length]} />)}</Pie><Tooltip contentStyle={tip} /></PieChart>
              </ResponsiveContainer>
              <ul className="legend-list">{tools.map((t, i) => <li key={t.name}><i style={{ background: TOOL_VARS[i % TOOL_VARS.length] }} />{t.name}<b>{t.value}</b></li>)}</ul>
            </div>) : <p className="muted">No problems.</p>}
        </Figure>

        <Figure title="Are things getting better?" note="Problems at each check" wide>
          {points.length < 2 ? <p className="muted">Run the check a few more times and the trend will appear here.</p> : (
            <ResponsiveContainer width="100%" height={230}>
              <AreaChart data={points} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--line-soft)" />
                <XAxis dataKey="label" stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis allowDecimals={false} stroke="var(--ink-2)" tickLine={false} axisLine={false} fontSize={12} />
                <Tooltip contentStyle={tip} />
                {["low", "medium", "high", "critical"].map((k) => <Area key={k} type="monotone" dataKey={k} name={SEVERITY[k].word} stackId="1" stroke={SEV_VAR[k]} fill={SEV_VAR[k]} fillOpacity={0.55} />)}
              </AreaChart>
            </ResponsiveContainer>)}
        </Figure>

        <Figure title="What kind of problems" note="By type">
          <ul className="bars">{cats.map((c) => <li key={c.name}><span>{c.name}</span><div><i style={{ width: `${(c.value / maxCat) * 100}%` }} /></div><b>{c.value}</b></li>)}</ul>
        </Figure>

        <Figure title="Where to look first" note="Files with the most problems">
          <ul className="bars">{files.map(([f, n]) => <li key={f}><span title={f}>{shortFile(f)}</span><div><i style={{ width: `${(n / maxFile) * 100}%` }} /></div><b>{n}</b></li>)}</ul>
        </Figure>
      </div>
    </div>
  );
}
