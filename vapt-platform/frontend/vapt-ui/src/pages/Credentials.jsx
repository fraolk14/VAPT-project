import { useState } from "react";

import api from "../api/client";
import { Check, ConfirmButton, Empty, Field, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { fmtAgo, isAdmin, useLoad, useNotice } from "../components/kitUtils";

const sshBlank = { name: "", kind: "ssh_password", username: "", secret: "", passphrase: "", port: 22, host_scope: "", description: "", enabled: true };
const webBlank = {
  name: "", method: "form", target_origin: "", login_url: "", username: "", password: "", headers: "",
  username_field: "", password_field: "", token_path: "", logged_in_regex: "", exclude_regex: "(?i)log-?out|sign-?out",
};

function SshForm({ initial, editing, onSave, onCancel }) {
  const [f, setF] = useState(initial);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = (e) => {
    e.preventDefault();
    onSave({ ...f, port: Number(f.port) || 22, secret: f.secret || null, passphrase: f.passphrase || null,
      host_scope: f.host_scope.trim() || null, description: f.description.trim() || null });
  };
  return (
    <form onSubmit={submit}>
      <Field label="Name"><input className="so-input" required value={f.name} onChange={set("name")} placeholder="Linux servers (read-only)" /></Field>
      <Field label="Type">
        <select className="so-input" value={f.kind} onChange={set("kind")}>
          <option value="ssh_password">SSH password</option>
          <option value="ssh_key">SSH private key</option>
        </select>
      </Field>
      <Field label="Username"><input className="so-input" required autoComplete="off" value={f.username} onChange={set("username")} /></Field>
      <Field label="Port"><input className="so-input" type="number" min={1} max={65535} value={f.port} onChange={set("port")} /></Field>
      {f.kind === "ssh_key" ? (
        <>
          <Field label="Private key" wide hint={editing ? "Leave empty to keep the stored key" : "PEM / OpenSSH format"}>
            <textarea className="so-input cx-textarea" autoComplete="off" spellCheck="false" value={f.secret} onChange={set("secret")} required={!editing} />
          </Field>
          <Field label="Key passphrase"><input className="so-input" type="password" autoComplete="new-password" value={f.passphrase} onChange={set("passphrase")} /></Field>
        </>
      ) : (
        <Field label="Password" hint={editing ? "Leave empty to keep the stored password" : undefined}>
          <input className="so-input" type="password" autoComplete="new-password" value={f.secret} onChange={set("secret")} required={!editing} />
        </Field>
      )}
      <Field label="Only for hosts" hint="Comma-separated CIDR ranges or host names; empty = any in-scope host"><input className="so-input" value={f.host_scope} onChange={set("host_scope")} /></Field>
      <Field label="Description"><input className="so-input" value={f.description} onChange={set("description")} /></Field>
      <Check checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })}>Enabled</Check>
      <div className="op-row op-wide">
        <button type="submit" className="cc-btn cc-btn--primary">{editing ? "Save" : "Add credential"}</button>
        {onCancel ? <button type="button" className="cc-btn" onClick={onCancel}>Cancel</button> : null}
      </div>
    </form>
  );
}

function parseHeaders(text) {
  const out = {};
  text.split("\n").map((l) => l.trim()).filter(Boolean).forEach((line) => {
    const i = line.indexOf(":");
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  });
  return out;
}

function WebForm({ initial, editing, onSave, onCancel }) {
  const [f, setF] = useState(initial);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = (e) => {
    e.preventDefault();
    const headers = f.method === "header" && f.headers.trim() ? parseHeaders(f.headers) : null;
    onSave({
      name: f.name.trim(), method: f.method, target_origin: f.target_origin.trim(), login_url: f.login_url.trim() || null,
      username: f.username.trim() || null, password: f.password || null, headers,
      username_field: f.username_field.trim() || null, password_field: f.password_field.trim() || null,
      token_path: f.token_path.trim() || null, logged_in_regex: f.logged_in_regex.trim() || null,
      exclude_regex: f.exclude_regex.split("\n").map((x) => x.trim()).filter(Boolean),
    });
  };
  const needsLogin = f.method === "form" || f.method === "json";
  return (
    <form onSubmit={submit}>
      <Field label="Name"><input className="so-input" required value={f.name} onChange={set("name")} placeholder="Shop test account" /></Field>
      <Field label="Method">
        <select className="so-input" value={f.method} onChange={set("method")}>
          <option value="form">Login form</option>
          <option value="json">JSON login (API / SPA)</option>
          <option value="basic">HTTP basic</option>
          <option value="header">Fixed header (token / cookie)</option>
        </select>
      </Field>
      <Field label="Site" hint="https://app.example.com — the profile only signs in there"><input className="so-input" required value={f.target_origin} onChange={set("target_origin")} /></Field>
      {needsLogin ? <Field label="Login URL" hint="Same site, e.g. /login"><input className="so-input" required value={f.login_url} onChange={set("login_url")} /></Field> : null}
      {f.method !== "header" ? (
        <>
          <Field label="Username"><input className="so-input" autoComplete="off" value={f.username} onChange={set("username")} /></Field>
          <Field label="Password" hint={editing ? "Leave empty to keep the stored password" : undefined}><input className="so-input" type="password" autoComplete="new-password" value={f.password} onChange={set("password")} /></Field>
        </>
      ) : (
        <Field label="Headers" wide hint={editing ? "One per line, Name: value. Leave empty to keep the stored headers." : "One per line, e.g. Authorization: Bearer …"}>
          <textarea className="so-input cx-textarea" autoComplete="off" spellCheck="false" value={f.headers} onChange={set("headers")} />
        </Field>
      )}
      {needsLogin ? (
        <>
          <Field label="Username field" hint="Default: detected"><input className="so-input" value={f.username_field} onChange={set("username_field")} /></Field>
          <Field label="Password field" hint="Default: detected"><input className="so-input" value={f.password_field} onChange={set("password_field")} /></Field>
        </>
      ) : null}
      {f.method === "json" ? <Field label="Token path" hint="e.g. data.access_token"><input className="so-input" value={f.token_path} onChange={set("token_path")} /></Field> : null}
      <Field label="Signed-in check (regex)" hint="Text only seen when signed in, e.g. Sign out"><input className="so-input" value={f.logged_in_regex} onChange={set("logged_in_regex")} /></Field>
      <Field label="Never visit (regex per line)" wide hint="Keeps the scanner from signing itself out"><textarea className="so-input cx-textarea" value={f.exclude_regex} onChange={set("exclude_regex")} /></Field>
      <div className="op-row op-wide">
        <button type="submit" className="cc-btn cc-btn--primary">{editing ? "Save" : "Add profile"}</button>
        {onCancel ? <button type="button" className="cc-btn" onClick={onCancel}>Cancel</button> : null}
      </div>
    </form>
  );
}

export default function Credentials({ user }) {
  const [ssh, reloadSsh, sshErr] = useLoad(() => api.get("/credentials/ssh").then((r) => r.data));
  const [web, reloadWeb] = useLoad(() => api.get("/credentials/web").then((r) => r.data));
  const [notice, setNotice, run] = useNotice();
  const [editing, setEditing] = useState(null);
  const [testHost, setTestHost] = useState({});
  const admin = isAdmin(user);

  if (sshErr === "forbidden") return <Forbidden title="Scan credentials" />;

  const saveSsh = async (body, id) => {
    const res = await run(() => (id ? api.put(`/credentials/ssh/${id}`, body) : api.post("/credentials/ssh", body)), id ? "Credential saved." : "Credential added. The secret is encrypted and never shown again.");
    if (res) { setEditing(null); reloadSsh(); }
  };
  const saveWeb = async (body, id) => {
    const res = await run(() => (id ? api.put(`/credentials/web/${id}`, body) : api.post("/credentials/web", body)), id ? "Profile saved." : "Profile added. Secrets are encrypted and never shown again.");
    if (res) { setEditing(null); reloadWeb(); }
  };

  return (
    <Page title="Scan credentials" tools={<button type="button" className="cc-btn" onClick={() => { reloadSsh(); reloadWeb(); }}>Refresh</button>}>
      <Notice notice={notice || (sshErr ? { ok: false, text: sshErr } : null)} onClose={() => setNotice(null)} />
      <p className="an-note">Authenticated scans find far more: missing patches and weak configuration on hosts, and the pages behind a login on web apps. Secrets are encrypted at rest, never returned by the API, and only used against in-scope targets.{admin ? "" : " Only administrators add or change credentials."}</p>

      <Panel title={`SSH credentials for network scans (${(ssh || []).length})`}>
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Name</th><th scope="col">Account</th><th scope="col">Hosts</th><th scope="col">Last used</th>{admin ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {(ssh || []).map((c) => (editing === `ssh:${c.id}` ? (
                <tr key={c.id}><td colSpan={5}><div className="op-form"><SshForm editing initial={{ ...sshBlank, ...c, secret: "", passphrase: "", host_scope: c.host_scope || "", description: c.description || "" }} onSave={(b) => saveSsh(b, c.id)} onCancel={() => setEditing(null)} /></div></td></tr>
              ) : (
                <tr key={c.id}>
                  <td>{c.name} {c.enabled ? null : <Status tone="warn">Disabled</Status>}{c.description ? <span className="so-sub" style={{ display: "block" }}>{c.description}</span> : null}</td>
                  <td className="cc-mono">{c.username}:{c.port}<span className="so-sub" style={{ display: "block" }}>{c.kind === "ssh_key" ? "private key" : "password"}</span></td>
                  <td className="so-sub">{c.host_scope || "any in-scope host"}</td>
                  <td className="so-sub">{c.last_used_at ? fmtAgo(c.last_used_at) : "never"}</td>
                  {admin ? (
                    <td>
                      <div className="cx-actions">
                        <input className="so-input" style={{ width: 150 }} placeholder="test host" aria-label={`Host to test ${c.name} against`} value={testHost[c.id] || ""} onChange={(e) => setTestHost({ ...testHost, [c.id]: e.target.value })} />
                        <button type="button" className="cc-btn" disabled={!testHost[c.id]} onClick={() => run(() => api.post(`/credentials/ssh/${c.id}/test`, { host: testHost[c.id] }), (r) => r.data.message).then((r) => { if (r?.data && !r.data.ok) setNotice({ ok: false, text: r.data.message }); })}>Test</button>
                        <button type="button" className="cc-btn" onClick={() => setEditing(`ssh:${c.id}`)}>Edit</button>
                        <ConfirmButton confirmText="Delete?" onConfirm={() => run(() => api.delete(`/credentials/ssh/${c.id}`), "Credential deleted.").then((r) => r && reloadSsh())}>Delete</ConfirmButton>
                      </div>
                    </td>
                  ) : null}
                </tr>
              )))}
            </tbody>
          </table>
        </div>
        {ssh && !ssh.length ? <Empty>No SSH credentials.</Empty> : null}
        {admin ? (
          <details className="op-form" open={editing === "ssh:new"} onToggle={(ev) => setEditing(ev.currentTarget.open ? "ssh:new" : null)}>
            <summary>Add an SSH credential</summary>
            {editing === "ssh:new" ? <SshForm initial={sshBlank} onSave={(b) => saveSsh(b)} /> : null}
          </details>
        ) : null}
        <p className="an-note">Use a dedicated, least-privilege account. The first sign-in to a host pins its SSH host key; a changed key stops the scan until an administrator accepts it.</p>
      </Panel>

      <Panel title={`Web sign-in profiles (${(web || []).length})`}>
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Name</th><th scope="col">Site</th><th scope="col">Method</th><th scope="col">Last test</th>{admin ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {(web || []).map((p) => (editing === `web:${p.id}` ? (
                <tr key={p.id}><td colSpan={5}><div className="op-form"><WebForm editing initial={{ ...webBlank, ...p, password: "", headers: "", login_url: p.login_url || "", username: p.username || "", username_field: p.username_field || "", password_field: p.password_field || "", token_path: p.token_path || "", logged_in_regex: p.logged_in_regex || "", exclude_regex: (p.exclude_regex || []).join("\n") }} onSave={(b) => saveWeb(b, p.id)} onCancel={() => setEditing(null)} /></div></td></tr>
              ) : (
                <tr key={p.id}>
                  <td>{p.name}{p.username ? <span className="so-sub" style={{ display: "block" }}>as {p.username}</span> : null}</td>
                  <td className="cc-mono">{p.target_origin}{p.login_url ? <span className="so-sub" style={{ display: "block" }}>{p.login_url}</span> : null}</td>
                  <td>{p.method}</td>
                  <td>{p.last_test_ok == null ? <span className="cc-muted">not tested</span> : <Status tone={p.last_test_ok ? "ok" : "bad"} title={p.last_test_message}>{p.last_test_ok ? "Signed in" : "Failed"}</Status>}
                    {p.last_test_message ? <span className="so-sub" style={{ display: "block" }}>{p.last_test_message}</span> : null}</td>
                  {admin ? (
                    <td>
                      <div className="cx-actions">
                        <button type="button" className="cc-btn" onClick={() => run(() => api.post(`/credentials/web/${p.id}/test`), (r) => r.data.message).then((r) => { if (r?.data && !r.data.ok) setNotice({ ok: false, text: r.data.message }); reloadWeb(); })}>Test sign-in</button>
                        <button type="button" className="cc-btn" onClick={() => setEditing(`web:${p.id}`)}>Edit</button>
                        <ConfirmButton confirmText="Delete?" onConfirm={() => run(() => api.delete(`/credentials/web/${p.id}`), "Profile deleted.").then((r) => r && reloadWeb())}>Delete</ConfirmButton>
                      </div>
                    </td>
                  ) : null}
                </tr>
              )))}
            </tbody>
          </table>
        </div>
        {web && !web.length ? <Empty>No sign-in profiles.</Empty> : null}
        {admin ? (
          <details className="op-form" open={editing === "web:new"} onToggle={(ev) => setEditing(ev.currentTarget.open ? "web:new" : null)}>
            <summary>Add a web sign-in profile</summary>
            {editing === "web:new" ? <WebForm initial={webBlank} onSave={(b) => saveWeb(b)} /> : null}
          </details>
        ) : null}
      </Panel>
    </Page>
  );
}
