import React, { useCallback, useEffect, useMemo, useState } from "react";
import { agent, setAgentToken } from "./api.js";
import { Icon, Logo, Notice } from "./ui.jsx";
import { RunDialog, SettingsDialog } from "./dialogs.jsx";
import { remember, session } from "./store.js";
import Home from "./views/Home.jsx";
import Problems from "./views/Problems.jsx";
import Fixes from "./views/Fixes.jsx";
import History from "./views/History.jsx";
import Network from "./views/Network.jsx";
import Alerts from "./views/Alerts.jsx";
import Dashboard from "./views/Dashboard.jsx";
import Programs from "./views/Programs.jsx";
import GitHub from "./views/GitHub.jsx";

const PAGES = [
  { id: "home", label: "Home", icon: "home", hint: "Where things stand" },
  {
    id: "dashboard",
    label: "Dashboard",
    icon: "chart",
    hint: "Charts and trends",
  },
  {
    id: "problems",
    label: "Problems",
    icon: "list",
    hint: "Everything found",
    group: "Security",
  },
  { id: "fixes", label: "Fixes", icon: "wrench", hint: "Review and approve" },
  {
    id: "programs",
    label: "Programs",
    icon: "cpu",
    hint: "Test a program safely",
  },
  {
    id: "github",
    label: "GitHub",
    icon: "branch",
    hint: "Automatic checks",
    group: "Automation",
  },
  {
    id: "history",
    label: "History",
    icon: "clock",
    hint: "What the assistant did",
  },
  {
    id: "network",
    label: "Network",
    icon: "wifi",
    hint: "Your connection",
    group: "Network",
  },
  {
    id: "alerts",
    label: "Live alerts",
    icon: "bell",
    hint: "Unusual activity",
  },
];
const pageFromHash = () =>
  PAGES.find((p) => p.id === window.location.hash.replace("#/", ""))?.id ||
  "home";

export default function App() {
  const [page, setPage] = useState(pageFromHash());
  const [data, setData] = useState(null);
  const [runs, setRuns] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [status, setStatus] = useState(null);
  const [offline, setOffline] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [token, setTokenState] = useState(session.get("agent-token") || "");
  const [dialog, setDialog] = useState(null); // {type:"run", mode} | {type:"settings"}
  const [filter, setFilter] = useState("all");
  const [approver, setApproverState] = useState(remember.get("approver") || "");

  const setToken = (t) => {
    setTokenState(t);
    setAgentToken(t);
    session.set("agent-token", t);
  };
  const setApprover = (n) => {
    setApproverState(n);
    remember.set("approver", n);
  };
  useEffect(() => {
    setAgentToken(token);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const go = useCallback((id) => {
    window.location.hash = `#/${id}`;
  }, []);
  useEffect(() => {
    const h = () => setPage(pageFromHash());
    window.addEventListener("hashchange", h);
    return () => window.removeEventListener("hashchange", h);
  }, []);
  useEffect(() => {
    window.scrollTo({ top: 0 });
    document.title = `${PAGES.find((p) => p.id === page).label} | Network Intelligence`;
  }, [page]);

  const reload = useCallback(async () => {
    try {
      const [s, f, r, a] = await Promise.all([
        agent.status(),
        agent.findings(),
        agent.runs(),
        agent.approvals(),
      ]);
      setStatus(s);
      setData(f);
      setRuns(r);
      setApprovals(a);
      setOffline(false);
    } catch {
      setOffline(true);
    } finally {
      setLoaded(true);
    }
  }, []);
  useEffect(() => {
    reload();
  }, [reload]);
  useEffect(() => {
    const t = setInterval(reload, status?.run_in_progress ? 2000 : 6000);
    return () => clearInterval(t);
  }, [reload, status?.run_in_progress]);

  const openRun = (mode = "observe") => setDialog({ type: "run", mode });
  const shared = useMemo(
    () => ({
      data,
      runs,
      approvals,
      status,
      go,
      openRun,
      reload,
      filter,
      setFilter,
      approver,
      setApprover,
    }),
    [data, runs, approvals, status, filter, approver, go, reload],
  );
  const pending = approvals.filter((a) => a.status === "pending").length;

  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand">
          <Logo />
          <div>
            <strong>Network Intelligence</strong>
            <span>Your security assistant</span>
          </div>
        </div>
        <nav aria-label="Main">
          {PAGES.map((p) => (
            <React.Fragment key={p.id}>
              {p.group && <span className="nav-group">{p.group}</span>}
              <button
                key={p.id}
                className={`nav ${page === p.id ? "on" : ""}`}
                aria-current={page === p.id ? "page" : undefined}
                onClick={() => go(p.id)}
              >
                <Icon name={p.icon} />
                <span className="nav-text">
                  <span>{p.label}</span>
                  <small>{p.hint}</small>
                </span>
                {p.id === "fixes" && pending > 0 && (
                  <span
                    className="badge-count"
                    aria-label={`${pending} waiting for you`}
                  >
                    {pending}
                  </span>
                )}
              </button>
            </React.Fragment>
          ))}
        </nav>
        <div className="rail-foot">
          <p className="rail-status">
            <span
              className={`dot ${offline ? "bad" : status?.llm?.configured ? "ok" : "warn"}`}
            />
            {offline
              ? "Assistant offline"
              : status?.llm?.configured
                ? "AI assistant connected"
                : "AI not connected"}
          </p>
          <button
            className="nav subtle"
            onClick={() => setDialog({ type: "settings" })}
          >
            <Icon name="gear" />
            <span className="nav-text">
              <span>Settings</span>
            </span>
          </button>
        </div>
      </aside>

      <main id="main">
        {status?.run_in_progress && (
          <div className="working" role="status">
            <span className="bar" />
            The assistant is working. This usually takes about a minute, and
            this page will update by itself.
          </div>
        )}
        {offline && loaded && page !== "network" ? (
          <Notice tone="bad">
            <strong>Can't reach the assistant.</strong> Refresh the page. If you
            are running locally, start the backend from the <code>backend</code>{" "}
            folder with{" "}
            <code>uvicorn app.agent.main:app --host 127.0.0.1 --port 8001</code>
            . For a hosted site, check the service health and deployment logs.
          </Notice>
        ) : null}
        {!loaded ? (
          <p className="muted pad">Loading…</p>
        ) : (
          <>
            {page === "home" && <Home {...shared} />}
            {page === "dashboard" && <Dashboard {...shared} />}
            {page === "programs" && <Programs />}
            {page === "github" && <GitHub {...shared} />}
            {page === "problems" && <Problems {...shared} />}
            {page === "fixes" && <Fixes {...shared} />}
            {page === "history" && <History {...shared} />}
            {page === "network" && <Network />}
            {page === "alerts" && <Alerts {...shared} />}
          </>
        )}
      </main>

      {dialog?.type === "run" && (
        <RunDialog
          initial={dialog.mode}
          token={token}
          setToken={setToken}
          data={data}
          onClose={() => setDialog(null)}
          onStarted={() => {
            setDialog(null);
            reload();
            go("home");
          }}
        />
      )}
      {dialog?.type === "settings" && (
        <SettingsDialog
          token={token}
          setToken={setToken}
          status={status}
          onClose={() => setDialog(null)}
        />
      )}
    </div>
  );
}
