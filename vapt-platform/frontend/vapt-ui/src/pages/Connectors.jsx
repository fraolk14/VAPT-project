import { useState } from "react";

import api from "../api/client";
import { Check, ConfirmButton, Empty, Field, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { SEVERITIES, fmtAgo, isAdmin, useLoad, useNotice } from "../components/kitUtils";

const KINDS = {
  jira: { label: "Jira", category: "Tickets", secret: "API token or personal access token" },
  servicenow: { label: "ServiceNow", category: "Tickets", secret: "Password" },
  splunk_hec: { label: "Splunk HEC", category: "SIEM", secret: "HEC token" },
  syslog: { label: "Syslog (CEF / JSON)", category: "SIEM", secret: null },
};
const EVENTS = [["finding.new", "New findings"], ["finding.status", "Status changes"], ["scan.finished", "Finished scans"], ["audit", "Audit log"]];
const FACILITIES = ["local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7", "user", "daemon", "auth", "authpriv"];

const defaults = {
  jira: { base_url: "", project_key: "", issue_type: "Bug", username: "", labels: "vapt", done_resolves: false, verify_tls: true },
  servicenow: { instance_url: "", table: "incident", username: "", assignment_group: "", category: "", done_resolves: false, verify_tls: true },
  splunk_hec: { url: "", index: "", sourcetype: "vapt:event", verify_tls: true, events: ["finding.new", "finding.status", "scan.finished"], min_severity: "low" },
  syslog: { host: "", port: "", protocol: "udp", format: "cef", framing: "lf", facility: "local0", verify_tls: true, ca_pem: "", events: ["finding.new", "finding.status", "scan.finished"], min_severity: "low" },
};

function ConnectorForm({ initial, editing, onSave, onCancel }) {
  const [name, setName] = useState(initial.name || "");
  const [kind, setKind] = useState(initial.kind || "jira");
  const [enabled, setEnabled] = useState(initial.enabled !== false);
  const [secret, setSecret] = useState("");
  const [cfg, setCfg] = useState(() => {
    const base = { ...defaults[initial.kind || "jira"], ...(initial.config || {}) };
    if (Array.isArray(base.labels)) base.labels = base.labels.join(", ");
    return base;
  });
  const set = (k) => (e) => setCfg({ ...cfg, [k]: e.target.value });
  const flag = (k) => (v) => setCfg({ ...cfg, [k]: v });
  const changeKind = (k) => { setKind(k); setCfg({ ...defaults[k] }); };
  const submit = (e) => {
    e.preventDefault();
    const config = { ...cfg };
    if (kind === "jira") config.labels = String(cfg.labels || "").split(",").map((x) => x.trim()).filter(Boolean);
    if (kind === "syslog") config.port = cfg.port ? Number(cfg.port) : undefined;
    onSave({ name: name.trim(), kind, enabled, config, secret: secret || null });
  };
  const meta = KINDS[kind];
  const siem = kind === "splunk_hec" || kind === "syslog";
  return (
    <form onSubmit={submit}>
      <Field label="Name"><input className="so-input" required value={name} onChange={(e) => setName(e.target.value)} placeholder={meta.label} /></Field>
      <Field label="Type">
        <select className="so-input" value={kind} disabled={editing} onChange={(e) => changeKind(e.target.value)}>
          {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v.category}: {v.label}</option>)}
        </select>
      </Field>
      {kind === "jira" ? (
        <>
          <Field label="Jira address"><input className="so-input" required value={cfg.base_url} onChange={set("base_url")} placeholder="https://yourcompany.atlassian.net" /></Field>
          <Field label="Project key"><input className="so-input" required value={cfg.project_key} onChange={set("project_key")} placeholder="SEC" /></Field>
          <Field label="Issue type"><input className="so-input" value={cfg.issue_type} onChange={set("issue_type")} /></Field>
          <Field label="Account e-mail" hint="Jira Cloud. Leave empty for a Server/Data Center personal access token."><input className="so-input" value={cfg.username || ""} onChange={set("username")} /></Field>
          <Field label="Labels" hint="Comma-separated"><input className="so-input" value={cfg.labels} onChange={set("labels")} /></Field>
        </>
      ) : null}
      {kind === "servicenow" ? (
        <>
          <Field label="Instance address"><input className="so-input" required value={cfg.instance_url} onChange={set("instance_url")} placeholder="https://yourcompany.service-now.com" /></Field>
          <Field label="Table"><input className="so-input" value={cfg.table} onChange={set("table")} /></Field>
          <Field label="User"><input className="so-input" required value={cfg.username} onChange={set("username")} /></Field>
          <Field label="Assignment group"><input className="so-input" value={cfg.assignment_group || ""} onChange={set("assignment_group")} /></Field>
          <Field label="Category"><input className="so-input" value={cfg.category || ""} onChange={set("category")} /></Field>
        </>
      ) : null}
      {kind === "splunk_hec" ? (
        <>
          <Field label="HEC address"><input className="so-input" required value={cfg.url} onChange={set("url")} placeholder="https://splunk.example.com:8088" /></Field>
          <Field label="Index"><input className="so-input" value={cfg.index || ""} onChange={set("index")} /></Field>
          <Field label="Sourcetype"><input className="so-input" value={cfg.sourcetype} onChange={set("sourcetype")} /></Field>
        </>
      ) : null}
      {kind === "syslog" ? (
        <>
          <Field label="Host"><input className="so-input" required value={cfg.host} onChange={set("host")} /></Field>
          <Field label="Protocol">
            <select className="so-input" value={cfg.protocol} onChange={set("protocol")}><option value="udp">UDP</option><option value="tcp">TCP</option><option value="tls">TLS</option></select>
          </Field>
          <Field label="Port" hint={cfg.protocol === "tls" ? "Default 6514" : "Default 514"}><input className="so-input" type="number" min={1} max={65535} value={cfg.port || ""} onChange={set("port")} /></Field>
          <Field label="Payload">
            <select className="so-input" value={cfg.format} onChange={set("format")}><option value="cef">CEF</option><option value="json">JSON</option></select>
          </Field>
          <Field label="Framing" hint="TCP/TLS">
            <select className="so-input" value={cfg.framing} onChange={set("framing")}><option value="lf">Newline</option><option value="octet">Octet counting (RFC 6587)</option></select>
          </Field>
          <Field label="Facility">
            <select className="so-input" value={cfg.facility} onChange={set("facility")}>{FACILITIES.map((f) => <option key={f} value={f}>{f}</option>)}</select>
          </Field>
          {cfg.protocol === "tls" ? <Field label="CA certificate (PEM)" wide hint="Only for a private CA"><textarea className="so-input cx-textarea" value={cfg.ca_pem || ""} onChange={set("ca_pem")} /></Field> : null}
        </>
      ) : null}
      {meta.secret ? (
        <Field label={meta.secret} hint={editing ? "Leave empty to keep the stored one" : "Encrypted, never shown again"}>
          <input className="so-input" type="password" autoComplete="new-password" required={!editing} value={secret} onChange={(e) => setSecret(e.target.value)} />
        </Field>
      ) : null}
      {siem ? (
        <>
          <Field label="Minimum severity">
            <select className="so-input" value={cfg.min_severity} onChange={set("min_severity")}>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select>
          </Field>
          <fieldset className="op-wide us-groups">
            <legend>Send</legend>
            {EVENTS.map(([k, l]) => (
              <Check key={k} checked={(cfg.events || []).includes(k)} onChange={(v) => setCfg({ ...cfg, events: v ? [...(cfg.events || []), k] : (cfg.events || []).filter((x) => x !== k) })}>{l}</Check>
            ))}
          </fieldset>
        </>
      ) : (
        <Check checked={cfg.done_resolves} onChange={flag("done_resolves")}>Closing the ticket resolves the finding (the next scan verifies the fix)</Check>
      )}
      {kind !== "syslog" || cfg.protocol === "tls" ? <Check checked={cfg.verify_tls} onChange={flag("verify_tls")}>Verify the TLS certificate</Check> : null}
      <Check checked={enabled} onChange={setEnabled}>Enabled</Check>
      <div className="op-row op-wide">
        <button type="submit" className="cc-btn cc-btn--primary">{editing ? "Save" : "Add connector"}</button>
        {onCancel ? <button type="button" className="cc-btn" onClick={onCancel}>Cancel</button> : null}
      </div>
    </form>
  );
}

function target(c) {
  const k = c.config || {};
  if (c.kind === "jira") return `${k.base_url} · ${k.project_key}`;
  if (c.kind === "servicenow") return `${k.instance_url} · ${k.table}`;
  if (c.kind === "splunk_hec") return k.url;
  return `${k.protocol}://${k.host}:${k.port || ""} · ${String(k.format || "").toUpperCase()}`;
}

export default function Connectors({ user }) {
  const [rows, reload, error] = useLoad(() => api.get("/connectors").then((r) => r.data), [], 30000);
  const admin = isAdmin(user);
  const [fwd, reloadFwd] = useLoad(() => (admin ? api.get("/connectors/forwarder").then((r) => r.data) : Promise.resolve(null)), [admin], 30000);
  const [notice, setNotice, run] = useNotice();
  const [editing, setEditing] = useState(null);
  const [since, setSince] = useState({});

  if (error === "forbidden") return <Forbidden title="Connectors" text="Connectors are managed by administrators and analysts." />;

  const save = async (body, id) => {
    const res = await run(() => (id ? api.put(`/connectors/${id}`, body) : api.post("/connectors", body)), id ? "Connector saved." : "Connector added.");
    if (res) { setEditing(null); reload(); }
  };
  const groups = [["Tickets", (rows || []).filter((c) => c.category === "ticketing")], ["SIEM", (rows || []).filter((c) => c.category !== "ticketing")]];

  return (
    <Page title="Connectors" tools={<button type="button" className="cc-btn" onClick={() => { reload(); reloadFwd(); }}>Refresh</button>}>
      <Notice notice={notice || (error ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />
      {admin && fwd ? (
        <p className="an-note">
          Event forwarder: {fwd.running ? <Status tone="ok">running</Status> : <Status tone="bad">stopped</Status>} · {fwd.queued} queued
          {Object.keys(fwd.waiting || {}).length ? ` · ${Object.values(fwd.waiting).reduce((a, b) => a + b, 0)} waiting for an unreachable SIEM (retried automatically)` : ""}
          {fwd.dropped ? ` · ${fwd.dropped} dropped (backlog full: use Backfill)` : ""}
        </p>
      ) : null}
      {groups.map(([label, list]) => (
        <Panel key={label} title={label === "Tickets" ? "Ticketing (Jira, ServiceNow)" : "SIEM forwarding (Splunk, syslog)"}
          tools={label === "Tickets" ? <button type="button" className="cc-btn" onClick={() => run(() => api.post("/connectors/tickets/sync"), (r) => `Checked ${r.data.checked} open ticket(s).`)}>Sync ticket status</button> : null}>
          <div className="so-table-wrap">
            <table className="so-table">
              <thead><tr><th scope="col">Name</th><th scope="col">Destination</th><th scope="col">Last activity</th>{admin ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
              <tbody>
                {list.map((c) => (editing === c.id ? (
                  <tr key={c.id}><td colSpan={4}><div className="op-form"><ConnectorForm editing initial={c} onSave={(b) => save(b, c.id)} onCancel={() => setEditing(null)} /></div></td></tr>
                ) : (
                  <tr key={c.id}>
                    <td>{c.name} {c.enabled ? null : <Status tone="warn">Disabled</Status>}<span className="so-sub" style={{ display: "block" }}>{KINDS[c.kind]?.label || c.kind}</span></td>
                    <td className="cc-mono op-break">{target(c)}</td>
                    <td>{c.last_status ? <Status tone={c.last_status === "ok" ? "ok" : "bad"}>{c.last_status}</Status> : <span className="cc-muted">none yet</span>}
                      <span className="so-sub" style={{ display: "block" }}>{c.last_activity_at ? fmtAgo(c.last_activity_at) : ""}{c.last_message ? ` · ${c.last_message}` : ""}</span></td>
                    {admin ? (
                      <td>
                        <div className="cx-actions">
                          <button type="button" className="cc-btn" onClick={() => run(() => api.post(`/connectors/${c.id}/test`), (r) => r.data.message).then((r) => { if (r?.data && !r.data.ok) setNotice({ ok: false, text: r.data.message }); reload(); })}>Test</button>
                          {c.category !== "ticketing" ? (
                            <>
                              <input className="so-input" type="date" style={{ width: 150 }} aria-label={`Re-send findings to ${c.name} since`} value={since[c.id] || ""} onChange={(e) => setSince({ ...since, [c.id]: e.target.value })} />
                              <button type="button" className="cc-btn" disabled={!since[c.id]} onClick={() => run(() => api.post(`/connectors/${c.id}/backfill`, { since: `${since[c.id]}T00:00:00Z` }), (r) => r.data.message)}>Backfill</button>
                            </>
                          ) : null}
                          <button type="button" className="cc-btn" onClick={() => setEditing(c.id)}>Edit</button>
                          <ConfirmButton confirmText="Delete?" onConfirm={() => run(() => api.delete(`/connectors/${c.id}`), "Connector deleted.").then((r) => r && reload())}>Delete</ConfirmButton>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                )))}
              </tbody>
            </table>
          </div>
          {rows && !list.length ? <Empty>{label === "Tickets" ? "No ticketing connector. Add one to open Jira or ServiceNow tickets from findings." : "No SIEM connector."}</Empty> : null}
        </Panel>
      ))}
      {admin ? (
        <Panel title="Add a connector">
          <details className="op-form" open={editing === "new"} onToggle={(ev) => setEditing(ev.currentTarget.open ? "new" : null)}>
            <summary>New connector</summary>
            {editing === "new" ? <ConnectorForm initial={{}} onSave={(b) => save(b)} /> : null}
          </details>
          <p className="an-note">Analysts open tickets from a finding's detail page. Ticket status is checked every 15 minutes.</p>
        </Panel>
      ) : null}
    </Page>
  );
}
