import { useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/client";
import { ConfirmButton, Empty, Field, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { fmtTime, isAdmin, isOperatorOrg, useLoad, useNotice } from "../components/kitUtils";

const slugify = (name) => name.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 41);

export default function Organisations({ user }) {
  const [tenants, reload, error] = useLoad(() => api.get("/operations/tenants").then((r) => r.data));
  const [notice, setNotice, run] = useNotice();
  const [form, setForm] = useState({ name: "", slug: "", touched: false });
  const [rename, setRename] = useState({});
  const admin = isAdmin(user);

  if (!isOperatorOrg(user) || error === "forbidden") return <Forbidden title="Organisations" text="Organisations are managed by the platform operator." />;

  const create = (e) => {
    e.preventDefault();
    run(() => api.post("/operations/tenants", { name: form.name.trim(), slug: form.slug }), (r) => `${r.data.name} created. Now add its first administrator under Users & access.`)
      .then((r) => { if (r) { setForm({ name: "", slug: "", touched: false }); reload(); window.dispatchEvent(new CustomEvent("vapt:tenants-updated")); } });
  };
  const update = (t, body, ok) => run(() => api.put(`/operations/tenants/${t.id}`, body), ok).then((r) => { if (r) { reload(); window.dispatchEvent(new CustomEvent("vapt:tenants-updated")); } });

  return (
    <Page title="Organisations" tools={<button type="button" className="cc-btn" onClick={reload}>Refresh</button>}>
      <Notice notice={notice || (error ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />
      <Panel title={`Organisations (${(tenants || []).length})`}>
        <p className="an-note">Each customer organisation sees only its own targets, scans, findings, scope, schedules, credentials and connectors. You (the platform operator) see all of them; pick one in the organisation switcher at the top to work on its behalf. Its own administrators manage its users.</p>
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Organisation</th><th scope="col">ID</th><th scope="col">Status</th><th scope="col">Created</th>{admin ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {(tenants || []).map((t) => (
                <tr key={t.id}>
                  <td>
                    {rename[t.id] !== undefined ? (
                      <form className="cx-actions" style={{ justifyContent: "flex-start" }} onSubmit={(e) => { e.preventDefault(); update(t, { name: rename[t.id].trim() }, "Renamed."); setRename({ ...rename, [t.id]: undefined }); }}>
                        <input className="so-input" required aria-label="Organisation name" value={rename[t.id]} onChange={(e) => setRename({ ...rename, [t.id]: e.target.value })} />
                        <button type="submit" className="cc-btn">Save</button>
                        <button type="button" className="cc-btn" onClick={() => setRename({ ...rename, [t.id]: undefined })}>Cancel</button>
                      </form>
                    ) : <>{t.name}{t.is_default ? <span className="so-sub"> · platform operator</span> : null}</>}
                  </td>
                  <td className="cc-mono">{t.id}</td>
                  <td>{t.status === "active" ? <Status tone="ok">Active</Status> : <Status tone="bad">Suspended</Status>}</td>
                  <td className="so-sub">{fmtTime(t.created_at)}</td>
                  {admin ? (
                    <td>
                      <div className="cx-actions">
                        <button type="button" className="cc-btn" onClick={() => setRename({ ...rename, [t.id]: t.name })}>Rename</button>
                        {!t.is_default ? (
                          t.status === "active" ? (
                            <ConfirmButton confirmText="Suspend? Its users are signed out." onConfirm={() => update(t, { status: "suspended" }, `${t.name} suspended.`)}>Suspend</ConfirmButton>
                          ) : (
                            <button type="button" className="cc-btn" onClick={() => update(t, { status: "active" }, `${t.name} re-activated.`)}>Re-activate</button>
                          )
                        ) : null}
                      </div>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {tenants && !tenants.length ? <Empty>No organisations.</Empty> : null}
        {admin ? (
          <details className="op-form">
            <summary>Add an organisation</summary>
            <form onSubmit={create}>
              <Field label="Name"><input className="so-input" required maxLength={120} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value, slug: form.touched ? form.slug : slugify(e.target.value) })} placeholder="Acme Corp" /></Field>
              <Field label="ID" hint="Lower-case letters, digits and dashes; cannot be changed later">
                <input className="so-input" required pattern="[a-z0-9][a-z0-9-]{1,40}" value={form.slug} onChange={(e) => setForm({ ...form, slug: e.target.value, touched: true })} />
              </Field>
              <button type="submit" className="cc-btn cc-btn--primary">Create organisation</button>
            </form>
          </details>
        ) : null}
        <p className="an-note">Next steps for a new organisation: <Link to="/admin">create its first administrator</Link> (choose the organisation), then switch to it and add its <Link to="/scope">authorized scope</Link>.</p>
      </Panel>
    </Page>
  );
}
