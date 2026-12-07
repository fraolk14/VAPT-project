/* Finding workflow beside the analysis workspace: status, risk acceptance (admin approval with
 * expiry), tickets in Jira/ServiceNow, and the discussion thread. */
import { useState } from "react";

import api from "../api/client";
import { ConfirmButton, Field, Notice, Panel, Status } from "./kit";
import { canOperate, endOfLocalDay, fmtAgo, fmtTime, isAdmin, localDay, useLoad, useNotice } from "./kitUtils";

const STATUS_TONE = { open: "bad", in_progress: "warn", resolved: "ok", false_positive: "warn", risk_accepted: "warn" };
const STATUS_LABEL = { open: "Open", in_progress: "In progress", resolved: "Resolved", false_positive: "False positive", risk_accepted: "Risk accepted" };

function inDays(n) {
  return localDay(new Date(Date.now() + n * 86400000).toISOString());
}

function RiskAcceptance({ finding, admin, run, onChange }) {
  const [form, setForm] = useState({ reason: "", expires: inDays(90) });
  const accepted = finding.status === "risk_accepted";
  const accept = (e) => {
    e.preventDefault();
    run(() => api.patch(`/findings/${finding.id}`, {
      status: "risk_accepted", risk_reason: form.reason.trim(),
      risk_expires_at: endOfLocalDay(form.expires),
    }), "Risk accepted. The finding reopens automatically when the acceptance expires.").then((r) => r && onChange());
  };
  return (
    <>
      {accepted ? (
        <dl className="cx-kv">
          <dt>Reason</dt><dd>{finding.risk_reason || "—"}</dd>
          <dt>Approved by</dt><dd>{finding.risk_accepted_by || "—"} · {fmtTime(finding.risk_accepted_at)}</dd>
          <dt>Expires</dt><dd>{fmtTime(finding.risk_expires_at)}</dd>
        </dl>
      ) : null}
      {admin ? (
        <details className="op-form">
          <summary>{accepted ? "Renew or change the acceptance" : "Accept the risk"}</summary>
          <form onSubmit={accept}>
            <Field label="Business reason" wide hint="Why the risk is acceptable and which compensating controls exist">
              <textarea className="so-input cx-textarea" required minLength={10} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
            </Field>
            <Field label="Expires" hint="At most one year; the finding reopens then">
              <input className="so-input" type="date" required min={inDays(1)} max={inDays(365)} value={form.expires} onChange={(e) => setForm({ ...form, expires: e.target.value })} />
            </Field>
            <button type="submit" className="cc-btn cc-btn--primary">{accepted ? "Renew acceptance" : "Accept risk"}</button>
          </form>
        </details>
      ) : !accepted ? (
        <p className="an-note">Only an administrator can accept a risk. Add a comment with the business reason and ask one to approve it.</p>
      ) : null}
    </>
  );
}

function Tickets({ findingId, operate, run }) {
  const [tickets, reload] = useLoad(() => api.get(`/findings/${findingId}/tickets`).then((r) => r.data), [findingId]);
  const [connectors] = useLoad(() => (operate ? api.get("/connectors").then((r) => r.data.filter((c) => c.category === "ticketing" && c.enabled)) : Promise.resolve([])), [operate]);
  const [choice, setChoice] = useState("");
  const usable = (connectors || []).filter((c) => !(tickets || []).some((t) => t.connector_id === c.id));
  const pick = choice || usable[0]?.id || "";
  return (
    <>
      <ul className="cc-list">
        {(tickets || []).map((t) => (
          <li key={t.id} className="an-overdue">
            <span className="an-overdue__main">
              <span>{t.url ? <a href={t.url} target="_blank" rel="noreferrer noopener">{t.key || "ticket"}</a> : t.key} <span className="so-sub">· {t.connector || t.system}</span></span>
              <span className="so-sub">{t.status || "status unknown"}{t.done ? " (done)" : ""} · checked {fmtAgo(t.last_synced_at)}{t.sync_error ? ` · ${t.sync_error}` : ""}</span>
            </span>
          </li>
        ))}
        {tickets && !tickets.length ? <li className="cc-empty">No ticket yet.</li> : null}
      </ul>
      {operate && usable.length ? (
        <div className="op-row">
          {usable.length > 1 ? (
            <select className="so-input" aria-label="Ticketing system" value={pick} onChange={(e) => setChoice(e.target.value)}>
              {usable.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          ) : null}
          <button type="button" className="cc-btn" onClick={() => run(() => api.post(`/findings/${findingId}/tickets`, { connector_id: pick }), (r) => `Ticket ${r.data.key || ""} ${r.data.created ? "created" : "already exists"}.`).then((r) => r && reload())}>
            Open ticket{usable.length === 1 ? ` in ${usable[0].name}` : ""}
          </button>
        </div>
      ) : null}
    </>
  );
}

function Comments({ findingId, user, operate, run }) {
  const [comments, reload] = useLoad(() => api.get(`/findings/${findingId}/comments`).then((r) => r.data), [findingId]);
  const [body, setBody] = useState("");
  const post = (e) => {
    e.preventDefault();
    run(() => api.post(`/findings/${findingId}/comments`, { body: body.trim() })).then((r) => { if (r) { setBody(""); reload(); } });
  };
  return (
    <>
      <ul className="cx-comments">
        {(comments || []).map((c) => (
          <li key={c.id}>
            <span className="so-sub"><strong>{c.author}</strong> · {fmtTime(c.created_at)}</span>
            <p>{c.body}</p>
            {operate && (c.author === user?.username || isAdmin(user)) ? (
              <ConfirmButton className="cc-btn" confirmText="Delete comment?" onConfirm={() => run(() => api.delete(`/findings/${findingId}/comments/${c.id}`), "Comment deleted.").then((r) => r && reload())}>Delete</ConfirmButton>
            ) : null}
          </li>
        ))}
        {comments && !comments.length ? <li className="cc-empty">No comments yet.</li> : null}
      </ul>
      {operate ? (
        <form className="op-form" onSubmit={post} style={{ borderStyle: "none", padding: 0 }}>
          <label className="op-wide"><span>Add a comment</span>
            <textarea className="so-input cx-textarea" required maxLength={8000} value={body} onChange={(e) => setBody(e.target.value)} placeholder="Context, decisions, fix status…" />
          </label>
          <button type="submit" className="cc-btn cc-btn--primary" disabled={!body.trim()}>Post comment</button>
        </form>
      ) : null}
    </>
  );
}

export default function FindingWorkflow({ findingId, user }) {
  const [finding, reload, error] = useLoad(() => api.get(`/findings/${findingId}`).then((r) => r.data), [findingId]);
  const [notice, setNotice, run] = useNotice();
  const operate = canOperate(user);
  const admin = isAdmin(user);
  if (error) return <Notice notice={{ ok: false, text: error === "forbidden" ? "You can't open this finding." : error }} />;
  if (!finding) return null;
  const setStatus = (status, ok) => run(() => api.patch(`/findings/${finding.id}`, { status }), ok).then((r) => r && reload());

  return (
    <div className="cx-grid">
      <Panel title="Status & risk">
        <Notice notice={notice} onClose={() => setNotice(null)} />
        <p>
          <Status tone={STATUS_TONE[finding.status] || "warn"}>{STATUS_LABEL[finding.status] || finding.status}</Status>
          {finding.assigned_to ? <span className="so-sub"> · assigned to {finding.assigned_to}</span> : null}
          {finding.sla_due_at ? <span className="so-sub"> · due {fmtTime(finding.sla_due_at)}</span> : null}
          {finding.verification_state && finding.verification_state !== "pending" ? <span className="so-sub"> · fix {finding.verification_state}</span> : null}
        </p>
        {operate ? (
          <div className="op-row">
            {finding.status !== "in_progress" ? <button type="button" className="cc-btn" onClick={() => setStatus("in_progress", "Marked in progress.")}>In progress</button> : null}
            {finding.status !== "resolved" ? <button type="button" className="cc-btn" onClick={() => setStatus("resolved", "Marked resolved. The next scan of the target verifies the fix.")}>Resolved</button> : null}
            {finding.status !== "open" ? <button type="button" className="cc-btn" onClick={() => setStatus("open", "Reopened.")}>Reopen</button> : null}
          </div>
        ) : null}
        <RiskAcceptance finding={finding} admin={admin} run={run} onChange={reload} />
        <h3 className="an-subhead">Tickets</h3>
        <Tickets findingId={finding.id} operate={operate} run={run} />
      </Panel>
      <Panel title={`Discussion (${finding.comment_count || 0})`}>
        <Comments findingId={finding.id} user={user} operate={operate} run={(fn, ok) => run(fn, ok).then((r) => { if (r) reload(); return r; })} />
      </Panel>
    </div>
  );
}
