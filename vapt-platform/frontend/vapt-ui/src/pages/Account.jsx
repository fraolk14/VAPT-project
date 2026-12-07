import { useState } from "react";

import api from "../api/client";
import { ConfirmButton, Empty, Field, Notice, Page, Panel, Status } from "../components/kit";
import { fmtAgo, fmtTime, useLoad, useNotice } from "../components/kitUtils";

function PasswordPanel({ user, run }) {
  const [f, setF] = useState({ current: "", next: "", confirm: "" });
  const local = (user?.auth_source || "local") === "local";
  const submit = async (e) => {
    e.preventDefault();
    if (f.next.length < 12) return run(() => Promise.reject({ response: { data: { detail: "Use at least 12 characters." } } }));
    if (f.next !== f.confirm) return run(() => Promise.reject({ response: { data: { detail: "The two new passwords don't match." } } }));
    const r = await run(() => api.post("/auth/password/change", { current_password: f.current, new_password: f.next }),
      (res) => `Password changed.${res.data.other_sessions_signed_out ? ` ${res.data.other_sessions_signed_out} other session(s) were signed out.` : ""}`);
    if (r) setF({ current: "", next: "", confirm: "" });
    return r;
  };
  if (!local) return <Panel title="Password"><p className="an-note">Your password is managed by your organisation's directory or SSO provider.</p></Panel>;
  return (
    <Panel title="Password">
      <form className="op-form" style={{ borderStyle: "none", padding: 0 }} onSubmit={submit}>
        <Field label="Current password"><input className="so-input" type="password" autoComplete="current-password" required value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} /></Field>
        <Field label="New password" hint="At least 12 characters; not your username"><input className="so-input" type="password" autoComplete="new-password" required value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} /></Field>
        <Field label="Confirm new password"><input className="so-input" type="password" autoComplete="new-password" required value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} /></Field>
        <button type="submit" className="cc-btn cc-btn--primary">Change password</button>
      </form>
      <p className="an-note">Changing the password signs out your other sessions.</p>
    </Panel>
  );
}

function MfaPanel({ user, policy, run, onUser }) {
  const [setup, setSetup] = useState(null); // {method, qr_svg, manual_entry_key} or {method: "email", destination}
  const [code, setCode] = useState("");
  const [proof, setProof] = useState({ password: "", code: "" });
  const enabled = Boolean(user?.mfa_enabled);
  const needsProof = enabled;

  const start = async (method) => {
    const body = needsProof ? { password: proof.password || null, code: proof.code || null } : null;
    const r = await run(() => api.post(method === "email" ? "/auth/mfa/setup-email" : "/auth/mfa/setup", body),
      method === "email" ? (res) => `A code was sent to ${res.data.destination}.` : null);
    if (r) setSetup({ method, ...r.data });
  };
  const verify = async (e) => {
    e.preventDefault();
    const r = await run(() => api.post("/auth/mfa/verify", { code, method: setup.method }), "Two-step sign-in is on.");
    if (r) { setSetup(null); setCode(""); setProof({ password: "", code: "" }); onUser(r.data); }
  };
  const disable = async () => {
    const r = await run(() => api.post("/auth/mfa/disable", { password: proof.password || null, code: proof.code || null }), "Two-step sign-in is off.");
    if (r) { setProof({ password: "", code: "" }); onUser(r.data); }
  };

  return (
    <Panel title="Two-step sign-in (MFA)" tools={enabled ? <Status tone="ok">On · {user.mfa_delivery_method === "email" ? "e-mail code" : "authenticator app"}</Status> : <Status tone="warn">Off</Status>}>
      {setup ? (
        <form onSubmit={verify}>
          {setup.method === "email" ? <p className="an-note">Enter the code we e-mailed to {setup.destination}.</p> : (
            <div className="cx-qr">
              {setup.qr_svg ? <img src={setup.qr_svg} alt="QR code for your authenticator app" /> : null}
              <div>
                <p className="an-note">Scan the code with your authenticator app, or enter this key:</p>
                <code>{setup.manual_entry_key}</code>
              </div>
            </div>
          )}
          <div className="cx-filters">
            <label>Code<input className="so-input" inputMode="numeric" autoComplete="one-time-code" maxLength={8} required value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} /></label>
            <button type="submit" className="cc-btn cc-btn--primary">Confirm</button>
            <button type="button" className="cc-btn" onClick={() => setSetup(null)}>Cancel</button>
          </div>
        </form>
      ) : (
        <>
          <p className="an-note">{enabled ? "Replacing or turning off your second step needs your password or a current code." : "Protect your account with a code from an authenticator app (recommended) or e-mail."}{policy?.mfa_required ? " Your organisation requires it." : ""}</p>
          {needsProof ? (
            <div className="cx-filters">
              <label>Password<input className="so-input" type="password" autoComplete="current-password" value={proof.password} onChange={(e) => setProof({ ...proof, password: e.target.value })} /></label>
              <label>or current code<input className="so-input" inputMode="numeric" maxLength={8} value={proof.code} onChange={(e) => setProof({ ...proof, code: e.target.value.replace(/\D/g, "") })} /></label>
            </div>
          ) : null}
          <div className="op-row">
            <button type="button" className="cc-btn cc-btn--primary" onClick={() => start("totp")}>{enabled ? "Use a new authenticator app" : "Set up an authenticator app"}</button>
            <button type="button" className="cc-btn" onClick={() => start("email")}>{enabled && user.mfa_delivery_method === "email" ? "Re-confirm e-mail codes" : "Use e-mail codes"}</button>
            {enabled && !policy?.mfa_required ? <ConfirmButton confirmText="Turn off two-step sign-in?" onConfirm={disable}>Turn off</ConfirmButton> : null}
          </div>
        </>
      )}
    </Panel>
  );
}

export default function Account({ user, onUserChange }) {
  const [notice, setNotice, run] = useNotice();
  const [sessions, reloadSessions] = useLoad(() => api.get("/auth/sessions").then((r) => r.data));
  const [policy] = useLoad(() => api.get("/auth/policy").then((r) => r.data));
  const [me, setMe] = useState(user);
  const onUser = (u) => { setMe(u); onUserChange?.(u); };
  const active = (sessions || []).filter((s) => s.is_active);

  return (
    <Page title="My account">
      <Notice notice={notice} onClose={() => setNotice(null)} />
      <div className="cx-grid">
        <Panel title="Profile">
          <dl className="cx-kv">
            <dt>Username</dt><dd className="cc-mono">{me?.username}</dd>
            <dt>E-mail</dt><dd>{me?.email}</dd>
            <dt>Role</dt><dd>{me?.role}</dd>
            {me?.tenant_id && me.tenant_id !== "default" ? <><dt>Organisation</dt><dd className="cc-mono">{me.tenant_id}</dd></> : null}
            <dt>Signs in with</dt><dd>{me?.auth_source === "local" ? "password" : me?.auth_source}</dd>
          </dl>
          <p className="an-note">Ask an administrator to change your name, e-mail or role.</p>
        </Panel>
        <MfaPanel user={me} policy={policy} run={run} onUser={onUser} />
        <PasswordPanel user={me} run={run} />
        <Panel title={`Sessions (${active.length} active)`}>
          <ul className="cc-list">
            {(sessions || []).slice(0, 15).map((s) => (
              <li key={s.id} className="an-overdue">
                <span className={`cc-dot cc-dot--${s.is_active ? "healthy" : "down"}`} aria-hidden="true" />
                <span className="an-overdue__main">
                  <span>{s.device_name || "Unknown device"} <span className="so-sub cc-mono">· {s.ip_address || "unknown IP"}</span></span>
                  <span className="so-sub">{s.is_active ? `Active · last seen ${fmtAgo(s.last_seen_at)}` : "Ended"} · signed in {fmtTime(s.created_at)}</span>
                </span>
                {s.is_active ? <button type="button" className="cc-btn" onClick={() => run(() => api.delete(`/auth/sessions/${s.id}`), "Session signed out.").then((r) => r && reloadSessions())}>Sign out</button> : null}
              </li>
            ))}
          </ul>
          {sessions && !sessions.length ? <Empty>No sessions.</Empty> : null}
          <p className="an-note">Signing out the session you are using ends this visit.</p>
        </Panel>
      </div>
    </Page>
  );
}
