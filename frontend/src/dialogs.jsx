import React, { useState } from "react";
import { agent, setAgentToken } from "./api.js";
import { AUTONOMY } from "./plain.js";
import { Dialog, Notice, Tag } from "./ui.jsx";
import { session } from "./store.js";

export function RunDialog({
  initial = "observe",
  token,
  setToken,
  data,
  onClose,
  onStarted,
}) {
  const [mode, setMode] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      setAgentToken(token);
      if (data?.ci && mode === "remediate")
        await agent.ciTestFixes(data.run_id);
      else if (data?.ci && mode === "propose")
        await agent.ciSuggestFixes(data.run_id);
      else if (data?.ci && mode === "observe")
        await agent.ciImport({ run_id: data.ci.run_id, autonomy: "observe" });
      else
        await agent.startRun({
          autonomy: mode,
          run_scanners: true,
          create_pr: true,
          trigger: "dashboard",
        });
      onStarted();
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  };
  return (
    <Dialog
      title="Check my project"
      onClose={onClose}
      footer={
        <>
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn primary"
            disabled={busy || !token}
            onClick={start}
          >
            {busy
              ? "Starting…"
              : mode === "observe"
                ? "Start the check"
                : mode === "propose"
                  ? "Suggest fixes"
                  : "Test fixes on a safe copy"}
          </button>
        </>
      }
    >
      <p className="lede">
        Choose how far the assistant should go. You can always run a bigger step
        later.
      </p>
      {mode === "remediate" && data?.ci?.source_snapshot && (
        <Notice tone="info">
          This uses the exact checked commit, tests fixes in a separate safe
          copy, then pushes a review branch and opens a GitHub pull request if
          your token permits it. It never merges the pull request.
        </Notice>
      )}
      <div
        className="choices"
        role="radiogroup"
        aria-label="How far should the assistant go?"
      >
        {Object.entries(AUTONOMY).map(([key, a]) => (
          <label key={key} className={`choice ${mode === key ? "on" : ""}`}>
            <input
              type="radio"
              name="mode"
              value={key}
              checked={mode === key}
              onChange={() => setMode(key)}
            />
            <span className="choice-title">
              {a.label}
              {key === "observe" && <Tag tone="good">Safest</Tag>}
            </span>
            <span className="choice-body">{a.detail}</span>
          </label>
        ))}
      </div>
      {!token && (
        <label className="field">
          Access key
          <input
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => {
              setToken(e.target.value);
            }}
            placeholder="Paste your access key"
          />
          <span className="hint">
            Needed to start checks and approve fixes. It is the AGENT_API_TOKEN
            value configured on the server (Render: service Environment; local:
            backend/.env).
          </span>
        </label>
      )}
      {error && <Notice tone="bad">{error}</Notice>}
    </Dialog>
  );
}

export function SettingsDialog({ token, setToken, status, onClose }) {
  const scanners = status?.scanners || {};
  return (
    <Dialog
      title="Settings and connections"
      onClose={onClose}
      footer={
        <button className="btn primary" onClick={onClose}>
          Done
        </button>
      }
    >
      <label className="field">
        Access key
        <input
          type="password"
          autoComplete="off"
          value={token}
          onChange={(e) => {
            setToken(e.target.value);
            setAgentToken(e.target.value);
            session.set("agent-token", e.target.value);
          }}
          placeholder="Paste your access key"
        />
        <span className="hint">
          Lets you start checks and approve fixes. It stays in this browser tab
          only and is forgotten when you close it.
        </span>
      </label>
      <h3 className="small-h">What is connected</h3>
      <ul className="status-list">
        <li>
          <span className={`dot ${status?.llm?.configured ? "ok" : "warn"}`} />
          {status?.llm?.configured
            ? `AI assistant: Gemini (${status.llm.model}) is connected.`
            : "AI assistant: not connected. Explanations use built-in guidance instead. Configure GEMINI_API_KEY on the server (Render: service Environment; local: backend/.env) to enable Gemini."}
        </li>
        {Object.entries(scanners).map(([name, ok]) => (
          <li key={name}>
            <span className={`dot ${ok ? "ok" : "warn"}`} />
            {ok
              ? `${name} is installed.`
              : `${name} is not installed on the server, so its checks are skipped.`}
          </li>
        ))}
        <li>
          <span className={`dot ${status?.push_enabled ? "ok" : "off"}`} />
          {status?.push_enabled
            ? "Review requests are sent to GitHub."
            : "Review requests are not sent to GitHub (GitHub sending is switched off)."}
        </li>
        <li>
          <span className={`dot ${status?.merge_enabled ? "ok" : "off"}`} />
          {status?.merge_enabled
            ? "Approved fixes can be merged from here."
            : "Merging from here is switched off. A person merges on GitHub."}
        </li>
      </ul>
    </Dialog>
  );
}
