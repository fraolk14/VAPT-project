/* Small building blocks shared by the management pages (scope, schedules, credentials, connectors,
 * scanner nodes, attack surface, compliance, organisations, delta reports, account). They reuse the
 * command-center look (cc-*, so-*, op-* classes) so the new pages match the existing ones.
 * Non-component helpers (formatting, roles, data hooks) live in kitUtils.js. */
import { useState } from "react";

import "../commandcenter.css";
import "../scans.css";
import "../analytics.css";
import "../misconfig.css";
import "../ops.css";
import "../users.css";
import "../console.css";

export function Page({ title, tools, children, className = "" }) {
  return (
    <div className={`cc cx-page ${className}`}>
      <header className="cc-top">
        <div className="cc-top__title">
          <span className="cc-live-dot" aria-hidden="true" />
          <h1>{title}</h1>
        </div>
        {tools ? <div className="cc-top__tools">{tools}</div> : null}
      </header>
      {children}
    </div>
  );
}

export function Panel({ title, tools, children, className = "", label }) {
  return (
    <section className={`cc-panel sh-section ${className}`} aria-label={label || title}>
      {title ? (
        <header className="cc-panel__head cx-head">
          <h2>{title}</h2>
          {tools ? <div className="cx-head__tools">{tools}</div> : null}
        </header>
      ) : null}
      {children}
    </section>
  );
}

export function Status({ tone = "ok", children, title }) {
  return <span className={`op-status op-status--${tone}`} title={title}>{children}</span>;
}

export function Notice({ notice, onClose }) {
  if (!notice) return null;
  return (
    <p className={`${notice.ok ? "mc-ok" : "so-error"} op-notice cx-notice`} role={notice.ok ? "status" : "alert"}>
      <span>{notice.text}</span>
      {onClose ? <button type="button" className="cx-x" aria-label="Dismiss" onClick={onClose}>×</button> : null}
    </p>
  );
}

export function Field({ label, hint, wide = false, children }) {
  return (
    <label className={wide ? "op-wide" : undefined}>
      <span>{label}</span>
      {children}
      {hint ? <small className="cx-hint">{hint}</small> : null}
    </label>
  );
}

export function Check({ checked, onChange, children, disabled }) {
  return (
    <label className="cc-check cx-check">
      <input type="checkbox" checked={Boolean(checked)} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      {children}
    </label>
  );
}

/** A button that asks once more before doing something destructive. */
export function ConfirmButton({ children, confirmText = "Are you sure?", onConfirm, className = "cc-btn", disabled }) {
  const [asking, setAsking] = useState(false);
  if (asking) {
    return (
      <span className="cx-confirm" role="group">
        <span className="so-sub">{confirmText}</span>
        <button type="button" className="cc-btn sh-btn-bad" onClick={() => { setAsking(false); onConfirm(); }}>Yes</button>
        <button type="button" className="cc-btn" onClick={() => setAsking(false)}>No</button>
      </span>
    );
  }
  return <button type="button" className={className} disabled={disabled} onClick={() => setAsking(true)}>{children}</button>;
}

export function Forbidden({ title, text }) {
  return (
    <Page title={title}>
      <p className="cc-empty">{text || "Your role can't open this page."}</p>
    </Page>
  );
}

export function Empty({ children }) {
  return <p className="cc-empty cx-empty">{children}</p>;
}

export function Sev({ value }) {
  const v = String(value || "info").toLowerCase();
  return <span className={`cx-sev cx-sev--${v}`}>{v}</span>;
}
