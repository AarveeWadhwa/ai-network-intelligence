import React, { useEffect, useRef } from "react";
import { SEVERITY } from "./plain.js";

const ICONS = {
  home: "M3 11.5 12 4l9 7.5M5.5 10v9.5h13V10",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  wrench: "M14.5 6.5a4 4 0 0 0-5 5L4 17l3 3 5.5-5.5a4 4 0 0 0 5-5l-2.5 2.5-2-.5-.5-2z",
  clock: "M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z",
  wifi: "M3 9a14 14 0 0 1 18 0M6 12.5a9.5 9.5 0 0 1 12 0M9 16a5 5 0 0 1 6 0M12 19.5h.01",
  bell: "M6 17V11a6 6 0 1 1 12 0v6l1.5 2h-15zM10 21h4",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19 12a7 7 0 0 0-.1-1.2l2-1.5-2-3.4-2.3.9a7 7 0 0 0-2-1.2L14.2 3h-4l-.4 2.6a7 7 0 0 0-2 1.2l-2.3-.9-2 3.4 2 1.5a7 7 0 0 0 0 2.4l-2 1.5 2 3.4 2.3-.9a7 7 0 0 0 2 1.2l.4 2.6h4l.4-2.6a7 7 0 0 0 2-1.2l2.3.9 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z",
  check: "M5 12.5l4.5 4.5L19 7.5",
  close: "M6 6l12 12M18 6 6 18",
  chart: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  cpu: "M9 9h6v6H9zM4 9h2M4 15h2M18 9h2M18 15h2M9 4v2M15 4v2M9 18v2M15 18v2M6 6h12v12H6z",
  branch: "M6 4v10M6 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM18 4a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM18 10c0 5-12 2-12 4",
  chevron: "M9 6l6 6-6 6",
};
export const Icon = ({ name, size = 18 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={ICONS[name]} />
  </svg>
);

export const Logo = () => (
  <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">
    <circle cx="16" cy="16" r="15" fill="var(--accent)" />
    <path d="M7 19c2.4-5.4 5-5.4 7.4 0s5 5.4 7.8 0c.9-1.8 1.9-3 3-3.6" fill="none" stroke="#fff" strokeWidth="2" strokeLinecap="round" />
    <circle cx="16" cy="10" r="1.8" fill="#fff" />
  </svg>
);

// Severity is always a word plus a color, never color alone.
export const Severity = ({ level }) => (
  <span className={`sev sev-${level}`}><i />{SEVERITY[level]?.word || level}</span>
);
export const Tag = ({ tone = "plain", children }) => <span className={`tag tag-${tone}`}>{children}</span>;

export const Empty = ({ title, children, action }) => (
  <div className="empty"><h3>{title}</h3><p>{children}</p>{action}</div>
);
export const Notice = ({ tone = "info", children }) => <div className={`notice notice-${tone}`} role={tone === "bad" ? "alert" : "status"}>{children}</div>;

export function Diff({ text }) {
  return (
    <pre className="diff" tabIndex={0}>
      {(text || "").split("\n").map((line, i) => {
        const cls = line.startsWith("+") && !line.startsWith("+++") ? "add" : line.startsWith("-") && !line.startsWith("---") ? "del" : line.startsWith("@@") ? "hunk" : "";
        return <div key={i} className={cls}>{line || " "}</div>;
      })}
    </pre>
  );
}

export const Disclosure = ({ summary, children, open }) => (
  <details className="disclosure" open={open}><summary>{summary}</summary><div className="disclosure-body">{children}</div></details>
);

function useEscape(onClose) {
  useEffect(() => {
    const h = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
}

export function Drawer({ title, onClose, children }) {
  useEscape(onClose);
  const ref = useRef(null);
  useEffect(() => { ref.current?.focus(); }, []);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={title}>
        <button ref={ref} className="icon-btn drawer-close" onClick={onClose} aria-label="Close"><Icon name="close" /></button>
        {children}
      </aside>
    </div>
  );
}

export function Dialog({ title, onClose, children, footer }) {
  useEscape(onClose);
  return (
    <div className="overlay center" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="dialog" role="dialog" aria-modal="true" aria-label={title}>
        <button className="icon-btn dialog-close" onClick={onClose} aria-label="Close"><Icon name="close" /></button>
        <h2>{title}</h2>
        {children}
        {footer && <div className="dialog-footer">{footer}</div>}
      </div>
    </div>
  );
}
