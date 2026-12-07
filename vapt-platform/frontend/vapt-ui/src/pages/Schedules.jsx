import { useState } from "react";
import { Link } from "react-router-dom";

import api from "../api/client";
import { ConfirmButton, Empty, Field, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { canOperate, fmtAgo, fmtTime, useLoad, useNotice } from "../components/kitUtils";

const CADENCES = [
  [60, "Every hour"], [360, "Every 6 hours"], [720, "Every 12 hours"], [1440, "Daily"], [10080, "Weekly"],
  [20160, "Every 2 weeks"], [43200, "Every 30 days"],
];

const cadenceLabel = (minutes) => {
  const m = Number(minutes);
  const known = CADENCES.find(([v]) => v === m);
  if (known) return known[1];
  if (m % 1440 === 0) return `Every ${m / 1440} days`;
  if (m % 60 === 0) return `Every ${m / 60} hours`;
  return `Every ${m} min`;
};

const blank = {
  job_name: "", tool: "zap", target: "", cadence_minutes: 1440, custom_minutes: "", first_run_at: "", enabled: true,
  pace: "auto", node_label: "", auth_profile_id: "", credential_ids: [], compliance_pack: "",
};

function toForm(job) {
  const o = job.options || {};
  const minutes = Number(job.cadence_minutes);
  const known = CADENCES.some(([v]) => v === minutes);
  return {
    ...blank, job_name: job.job_name, tool: job.tool, target: job.target, enabled: job.enabled,
    cadence_minutes: known ? minutes : "custom", custom_minutes: known ? "" : String(minutes),
    pace: o.pace || "auto", node_label: o.node_label || "", auth_profile_id: o.auth_profile_id || "",
    credential_ids: o.credential_ids || [], compliance_pack: o.compliance_pack || "",
  };
}

function toBody(form) {
  const options = {};
  if (form.tool === "zap" && form.pace !== "auto") options.pace = form.pace;
  if (form.tool === "zap" && form.auth_profile_id) options.auth_profile_id = form.auth_profile_id;
  if (form.tool === "openvas" && form.credential_ids.length) options.credential_ids = form.credential_ids;
  if (form.node_label.trim()) options.node_label = form.node_label.trim();
  if (form.compliance_pack) options.compliance_pack = form.compliance_pack;
  const minutes = form.cadence_minutes === "custom" ? Number(form.custom_minutes) : Number(form.cadence_minutes);
  return {
    job_name: form.job_name.trim(), tool: form.tool, target: form.target.trim(), cadence_minutes: minutes, options,
    enabled: form.enabled, first_run_at: form.first_run_at ? new Date(form.first_run_at).toISOString() : null,
  };
}

function ScheduleForm({ initial, lookups, onSave, onCancel, saveLabel }) {
  const [form, setForm] = useState(initial);
  const set = (key) => (e) => setForm({ ...form, [key]: e.target.value });
  const web = form.tool === "zap";
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSave(toBody(form)); }}>
      <Field label="Name"><input className="so-input" required maxLength={160} value={form.job_name} onChange={set("job_name")} placeholder="Weekly shop scan" /></Field>
      <Field label="Assessment">
        <select className="so-input" value={form.tool} onChange={set("tool")}>
          <option value="zap">Web application</option>
          <option value="openvas">Network</option>
        </select>
      </Field>
      <Field label="Target" hint={web ? "https://app.example.com" : "IP, host name or CIDR range"}><input className="so-input" required value={form.target} onChange={set("target")} /></Field>
      <Field label="How often">
        <select className="so-input" value={form.cadence_minutes} onChange={(e) => setForm({ ...form, cadence_minutes: e.target.value === "custom" ? "custom" : Number(e.target.value) })}>
          {CADENCES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          <option value="custom">Custom…</option>
        </select>
      </Field>
      {form.cadence_minutes === "custom" ? (
        <Field label="Every (minutes)" hint="15 minutes to 1 year"><input className="so-input" type="number" min={15} required value={form.custom_minutes} onChange={set("custom_minutes")} /></Field>
      ) : null}
      <Field label="First run" hint="Empty: one interval from now"><input className="so-input" type="datetime-local" value={form.first_run_at} onChange={set("first_run_at")} /></Field>
      {web ? (
        <>
          <Field label="Pace">
            <select className="so-input" value={form.pace} onChange={set("pace")}>
              <option value="auto">Auto</option><option value="polite">Polite</option><option value="balanced">Balanced</option><option value="fast">Fast</option>
            </select>
          </Field>
          <Field label="Sign-in profile" hint="Authenticated web scan">
            <select className="so-input" value={form.auth_profile_id} onChange={set("auth_profile_id")}>
              <option value="">None (unauthenticated)</option>
              {(lookups.web || []).map((p) => <option key={p.id} value={p.id}>{p.name} · {p.target_origin}</option>)}
            </select>
          </Field>
        </>
      ) : (
        <Field label="SSH credentials" hint="Authenticated network scan (hold Ctrl to pick several)">
          <select className="so-input" multiple value={form.credential_ids} onChange={(e) => setForm({ ...form, credential_ids: [...e.target.selectedOptions].map((o) => o.value) })}>
            {(lookups.ssh || []).filter((c) => c.enabled).map((c) => <option key={c.id} value={c.id}>{c.name} · {c.username}</option>)}
          </select>
        </Field>
      )}
      <Field label="Scanner label" hint="Run on scanner nodes with this label"><input className="so-input" value={form.node_label} onChange={set("node_label")} placeholder="any node" /></Field>
      <Field label="Compliance pack" hint="Score each run against a framework">
        <select className="so-input" value={form.compliance_pack} onChange={set("compliance_pack")}>
          <option value="">None</option>
          {(lookups.packs || []).map((p) => <option key={p.id} value={p.id}>{p.name} {p.version}</option>)}
        </select>
      </Field>
      <div className="op-row op-wide">
        <button type="submit" className="cc-btn cc-btn--primary">{saveLabel}</button>
        {onCancel ? <button type="button" className="cc-btn" onClick={onCancel}>Cancel</button> : null}
      </div>
    </form>
  );
}

export default function Schedules({ user }) {
  const [jobs, reload, error] = useLoad(() => api.get("/schedules/").then((r) => r.data), [], 30000);
  const [lookups] = useLoad(async () => {
    const [ssh, web, packs] = await Promise.allSettled([api.get("/credentials/ssh"), api.get("/credentials/web"), api.get("/compliance/packs")]);
    return {
      ssh: ssh.status === "fulfilled" ? ssh.value.data : [],
      web: web.status === "fulfilled" ? web.value.data : [],
      packs: packs.status === "fulfilled" ? packs.value.data : [],
    };
  });
  const [notice, setNotice, run] = useNotice();
  const [editing, setEditing] = useState(null);
  const operate = canOperate(user);

  if (error === "forbidden") return <Forbidden title="Scheduled scans" />;

  const save = async (body, id) => {
    const res = await run(() => (id ? api.put(`/schedules/${id}`, body) : api.post("/schedules/", body)), id ? "Schedule saved." : "Schedule created.");
    if (res) {
      setEditing(null);
      reload();
    }
  };
  const act = (fn, ok) => run(fn, ok).then((r) => r && reload());
  const packName = (id) => (lookups?.packs || []).find((p) => p.id === id)?.name || id;

  return (
    <Page title="Scheduled scans" tools={<button type="button" className="cc-btn" onClick={reload}>Refresh</button>}>
      <Notice notice={notice || (error ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />
      <Panel title={`Schedules (${(jobs || []).length})`}>
        <p className="an-note">A schedule runs on the authority of the person who last saved it: if they lose access or the target leaves the authorized scope, runs are refused and the reason is shown here.</p>
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Schedule</th><th scope="col">Target</th><th scope="col">Cadence</th><th scope="col">Next run</th><th scope="col">Last run</th>{operate ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {(jobs || []).map((j) => (editing === j.id ? (
                <tr key={j.id}><td colSpan={operate ? 6 : 5}><div className="op-form"><ScheduleForm initial={toForm(j)} lookups={lookups || {}} saveLabel="Save" onSave={(b) => save(b, j.id)} onCancel={() => setEditing(null)} /></div></td></tr>
              ) : (
                <tr key={j.id}>
                  <td>
                    {j.job_name}
                    <span className="so-sub" style={{ display: "block" }}>
                      {j.tool === "zap" ? "Web" : "Network"}{j.options?.auth_profile_id || j.options?.credential_ids?.length ? " · authenticated" : ""}
                      {j.options?.node_label ? ` · node "${j.options.node_label}"` : ""}{j.options?.compliance_pack ? ` · ${packName(j.options.compliance_pack)}` : ""}
                      {` · by ${j.created_by || "?"}`}
                    </span>
                  </td>
                  <td className="cc-mono">{j.target}</td>
                  <td>{cadenceLabel(j.cadence_minutes)}</td>
                  <td>{j.enabled ? fmtTime(j.next_run_at) : <Status tone="warn">Paused</Status>}</td>
                  <td>
                    {j.last_status ? <Status tone={j.last_status === "launched" ? "ok" : "bad"}>{j.last_status}</Status> : <span className="cc-muted">never</span>}
                    <span className="so-sub" style={{ display: "block" }}>{j.last_run_at ? fmtAgo(j.last_run_at) : ""}{j.last_message && j.last_status !== "launched" ? ` · ${j.last_message}` : ""}</span>
                    {j.last_scan_id ? <Link className="so-sub" to="/scans">View scan</Link> : null}
                  </td>
                  {operate ? (
                    <td>
                      <div className="cx-actions">
                        <button type="button" className="cc-btn" onClick={() => act(() => api.post(`/schedules/${j.id}/run`), "Scan launched.")}>Run now</button>
                        <button type="button" className="cc-btn" onClick={() => act(() => api.post(`/schedules/${j.id}/toggle`), j.enabled ? "Schedule paused." : "Schedule resumed.")}>{j.enabled ? "Pause" : "Resume"}</button>
                        <button type="button" className="cc-btn" onClick={() => setEditing(j.id)}>Edit</button>
                        <ConfirmButton confirmText="Delete?" onConfirm={() => act(() => api.delete(`/schedules/${j.id}`), "Schedule deleted.")}>Delete</ConfirmButton>
                      </div>
                    </td>
                  ) : null}
                </tr>
              )))}
            </tbody>
          </table>
        </div>
        {jobs && !jobs.length ? <Empty>No scheduled scans yet.</Empty> : null}
        {operate ? (
          <details className="op-form" open={editing === "new"} onToggle={(ev) => setEditing(ev.currentTarget.open ? "new" : null)}>
            <summary>Schedule a recurring scan</summary>
            {editing === "new" ? <ScheduleForm initial={blank} lookups={lookups || {}} saveLabel="Create schedule" onSave={(b) => save(b)} /> : null}
          </details>
        ) : null}
      </Panel>
    </Page>
  );
}
