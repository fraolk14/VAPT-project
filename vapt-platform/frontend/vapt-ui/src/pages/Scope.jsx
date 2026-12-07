import { useState } from "react";

import api from "../api/client";
import { Check, ConfirmButton, Empty, Field, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { fmtTime, isAdmin, isOperatorOrg, useLoad, useNotice } from "../components/kitUtils";

const KIND_HINT = {
  network: "IP address or CIDR range, e.g. 10.20.0.0/16",
  domain: "Domain, e.g. example.com",
  url: "Web application base URL, e.g. https://app.example.com",
};

const blank = {
  name: "", kind: "network", value: "", include_subdomains: true, owner: "", authorization_ref: "", notes: "",
  window_start_hour: "", window_end_hour: "", expires_at: "", enabled: true,
};

function toForm(entry) {
  return {
    ...blank, ...entry,
    owner: entry.owner || "", authorization_ref: entry.authorization_ref || "", notes: entry.notes || "",
    window_start_hour: entry.window_start_hour ?? "", window_end_hour: entry.window_end_hour ?? "",
    expires_at: entry.expires_at ? entry.expires_at.slice(0, 10) : "",
  };
}

function toBody(form) {
  const hour = (v) => (v === "" || v === null ? null : Number(v));
  return {
    name: form.name.trim(), kind: form.kind, value: form.value.trim(), include_subdomains: form.include_subdomains,
    owner: form.owner.trim() || null, authorization_ref: form.authorization_ref.trim() || null, notes: form.notes.trim() || null,
    window_start_hour: hour(form.window_start_hour), window_end_hour: hour(form.window_end_hour),
    expires_at: form.expires_at ? `${form.expires_at}T23:59:59Z` : null, enabled: form.enabled,
  };
}

function ScopeForm({ initial, onSave, onCancel, saveLabel }) {
  const [form, setForm] = useState(initial);
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSave(toBody(form)); }}>
      <Field label="Name"><input className="so-input" required maxLength={120} value={form.name} onChange={set("name")} placeholder="Production DMZ" /></Field>
      <Field label="Kind">
        <select className="so-input" value={form.kind} onChange={set("kind")}>
          <option value="network">Network (IP / CIDR)</option>
          <option value="domain">Domain</option>
          <option value="url">Web application (URL)</option>
        </select>
      </Field>
      <Field label="Value" hint={KIND_HINT[form.kind]}><input className="so-input" required value={form.value} onChange={set("value")} /></Field>
      <Field label="System owner / approver" hint="Who authorized the testing"><input className="so-input" value={form.owner} onChange={set("owner")} /></Field>
      <Field label="Authorization reference" hint="Contract, ticket or letter of authorization"><input className="so-input" value={form.authorization_ref} onChange={set("authorization_ref")} /></Field>
      <Field label="Expires" hint="Testing is no longer authorized after this day"><input className="so-input" type="date" value={form.expires_at} onChange={set("expires_at")} /></Field>
      <Field label="Window start (UTC hour)" hint="Both set: scans only inside the window"><input className="so-input" type="number" min={0} max={23} value={form.window_start_hour} onChange={set("window_start_hour")} /></Field>
      <Field label="Window end (UTC hour)"><input className="so-input" type="number" min={0} max={23} value={form.window_end_hour} onChange={set("window_end_hour")} /></Field>
      <Field label="Notes" wide><textarea className="so-input cx-textarea" value={form.notes} onChange={set("notes")} /></Field>
      {form.kind === "domain" ? <Check checked={form.include_subdomains} onChange={(v) => setForm({ ...form, include_subdomains: v })}>Include sub-domains</Check> : null}
      <Check checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })}>Enabled</Check>
      <div className="op-row op-wide">
        <button type="submit" className="cc-btn cc-btn--primary">{saveLabel}</button>
        {onCancel ? <button type="button" className="cc-btn" onClick={onCancel}>Cancel</button> : null}
      </div>
    </form>
  );
}

export default function Scope({ user }) {
  const [data, reload, error] = useLoad(() => api.get("/scope").then((r) => ({ ...r.data, loadedAt: Date.now() })));
  const [notice, setNotice, run] = useNotice();
  const [editing, setEditing] = useState(null);
  const [check, setCheck] = useState({ target: "", result: null });
  const admin = isAdmin(user);

  if (error === "forbidden") return <Forbidden title="Authorized scope" />;

  const entries = data?.entries || [];
  const enforce = data?.mode === "enforce";
  const now = data?.loadedAt || 0;

  const save = async (body, id) => {
    const res = await run(() => (id ? api.put(`/scope/${id}`, body) : api.post("/scope", body)), id ? "Scope entry saved." : "Scope entry added.");
    if (res) {
      setEditing(null);
      reload();
    }
  };

  const runCheck = async (e) => {
    e.preventDefault();
    const res = await run(() => api.post("/scope/check", { target: check.target.trim() }));
    if (res) setCheck({ ...check, result: res.data });
  };

  return (
    <Page title="Authorized scope" tools={<button type="button" className="cc-btn" onClick={reload}>Refresh</button>}>
      <Notice notice={notice || (error ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />

      <Panel title="Rules of engagement" tools={enforce ? <Status tone="ok">Enforced</Status> : <Status tone="warn">Not enforced</Status>}>
        <p className="an-note">
          {enforce
            ? "Scans, schedules, attack-surface probing and plugin tests run only against targets listed here (and inside their time windows). Everything else is refused and logged."
            : "Any target can be scanned. List the systems you are authorized to test, then switch enforcement on so nobody scans outside them by mistake."}
        </p>
        {admin && isOperatorOrg(user) ? (
          <div className="op-row">
            <button type="button" className={`cc-btn ${enforce ? "" : "cc-btn--primary"}`}
              onClick={() => run(() => api.put("/scope/settings/mode", { mode: enforce ? "open" : "enforce" }), enforce ? "Scope enforcement is off." : "Scope is now enforced.").then((r) => r && reload())}>
              {enforce ? "Stop enforcing" : "Enforce scope"}
            </button>
          </div>
        ) : null}
        <form className="cx-filters" onSubmit={runCheck}>
          <label>Check a target<input className="so-input" value={check.target} onChange={(e) => setCheck({ target: e.target.value, result: null })} placeholder="10.0.0.5, app.example.com or https://…" /></label>
          <button type="submit" className="cc-btn" disabled={!check.target.trim()}>Check</button>
          {check.result ? (
            <span>{check.result.allowed ? <Status tone="ok">Allowed</Status> : <Status tone="bad">Refused</Status>} <span className="so-sub">{check.result.reason}</span></span>
          ) : null}
        </form>
      </Panel>

      <Panel title={`Authorized targets (${entries.length})`}>
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Name</th><th scope="col">Target</th><th scope="col">Authorization</th><th scope="col">Window / expiry</th><th scope="col">Status</th>{admin ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {entries.map((e) => {
                const expired = e.expires_at && new Date(e.expires_at).getTime() < now;
                return editing === e.id ? (
                  <tr key={e.id}><td colSpan={admin ? 6 : 5}><div className="op-form"><ScopeForm initial={toForm(e)} saveLabel="Save" onSave={(b) => save(b, e.id)} onCancel={() => setEditing(null)} /></div></td></tr>
                ) : (
                  <tr key={e.id}>
                    <td>{e.name}{e.notes ? <span className="so-sub" style={{ display: "block" }}>{e.notes}</span> : null}</td>
                    <td className="cc-mono">{e.value}<span className="so-sub" style={{ display: "block" }}>{e.kind}{e.kind === "domain" && e.include_subdomains ? " + sub-domains" : ""}</span></td>
                    <td>{e.owner || <span className="cc-muted">no owner</span>}<span className="so-sub" style={{ display: "block" }}>{e.authorization_ref || "no reference"}</span></td>
                    <td className="so-sub">
                      {e.window_start_hour != null && e.window_end_hour != null ? `${e.window_start_hour}:00–${e.window_end_hour}:00 UTC` : "any time"}
                      <span style={{ display: "block" }}>{e.expires_at ? `until ${fmtTime(e.expires_at)}` : "no expiry"}</span>
                    </td>
                    <td>{!e.enabled ? <Status tone="warn">Disabled</Status> : expired ? <Status tone="bad">Expired</Status> : <Status tone="ok">Active</Status>}</td>
                    {admin ? (
                      <td>
                        <div className="cx-actions">
                          <button type="button" className="cc-btn" onClick={() => setEditing(e.id)}>Edit</button>
                          <ConfirmButton confirmText="Delete?" onConfirm={() => run(() => api.delete(`/scope/${e.id}`), "Scope entry deleted.").then((r) => r && reload())}>Delete</ConfirmButton>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {data && !entries.length ? <Empty>No authorized targets yet.</Empty> : null}
        {admin ? (
          <details className="op-form" open={editing === "new"} onToggle={(ev) => setEditing(ev.currentTarget.open ? "new" : null)}>
            <summary>Add an authorized target</summary>
            {editing === "new" ? <ScopeForm initial={blank} saveLabel="Add target" onSave={(b) => save(b)} /> : null}
          </details>
        ) : <p className="an-note">Only administrators change the scope.</p>}
      </Panel>
    </Page>
  );
}
