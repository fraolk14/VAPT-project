import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";

import api from "../api/client";
import { Check, ConfirmButton, Empty, Field, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { canOperate, fmtAgo, fmtTime, isAdmin, useLoad, useNotice } from "../components/kitUtils";

const blank = { domain: "", interval_hours: 24, brute_force: true, probe_http: true, add_to_inventory: true, enabled: true };

function DomainForm({ initial, editing, onSave, onCancel }) {
  const [f, setF] = useState(initial);
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSave({ ...f, interval_hours: Number(f.interval_hours) }); }}>
      <Field label="Domain" hint="A domain your organisation owns or is authorized to assess">
        <input className="so-input" required disabled={editing} value={f.domain} onChange={(e) => setF({ ...f, domain: e.target.value })} placeholder="example.com" />
      </Field>
      <Field label="Re-discover every">
        <select className="so-input" value={f.interval_hours} onChange={(e) => setF({ ...f, interval_hours: e.target.value })}>
          <option value={0}>Only on demand</option><option value={6}>6 hours</option><option value={24}>Day</option><option value={168}>Week</option><option value={720}>30 days</option>
        </select>
      </Field>
      <Check checked={f.brute_force} onChange={(v) => setF({ ...f, brute_force: v })}>Also try common sub-domain names (DNS)</Check>
      <Check checked={f.probe_http} onChange={(v) => setF({ ...f, probe_http: v })}>Probe HTTP/HTTPS on hosts inside the authorized scope</Check>
      <Check checked={f.add_to_inventory} onChange={(v) => setF({ ...f, add_to_inventory: v })}>Add resolving hosts to Targets</Check>
      <Check checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })}>Enabled</Check>
      <div className="op-row op-wide">
        <button type="submit" className="cc-btn cc-btn--primary">{editing ? "Save" : "Watch domain"}</button>
        {onCancel ? <button type="button" className="cc-btn" onClick={onCancel}>Cancel</button> : null}
      </div>
    </form>
  );
}

function Hosts({ domain }) {
  const [hosts] = useLoad(() => api.get(`/easm/domains/${domain.id}/hosts`).then((r) => {
    const weekAgo = Date.now() - 7 * 86400000;
    return r.data.map((h) => ({ ...h, isNew: new Date(h.first_seen).getTime() >= weekAgo }));
  }), [domain.id, domain.last_run_at]);
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const list = useMemo(() => (hosts || []).filter((h) => {
    if (filter === "live" && !h.live) return false;
    if (filter === "new" && !h.isNew) return false;
    if (filter === "dead" && h.resolves) return false;
    return !query || h.hostname.includes(query.toLowerCase());
  }), [hosts, filter, query]);
  return (
    <>
      <div className="mc-filters">
        <div className="cc-range" role="group" aria-label="Filter hosts">
          {[["all", "All"], ["live", "Live web"], ["new", "New this week"], ["dead", "Not resolving"]].map(([k, l]) => (
            <button key={k} type="button" aria-pressed={filter === k} onClick={() => setFilter(k)}>{l}</button>
          ))}
        </div>
        <input className="so-input mc-search" type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search host" aria-label="Search hosts" />
      </div>
      <div className="so-table-wrap">
        <table className="so-table">
          <thead><tr><th scope="col">Host</th><th scope="col">Addresses</th><th scope="col">Web</th><th scope="col">Found via</th><th scope="col">First seen</th></tr></thead>
          <tbody>
            {list.map((h) => (
              <tr key={h.id}>
                <td className="cc-mono">{h.hostname}{h.title ? <span className="so-sub" style={{ display: "block" }}>{h.title}</span> : null}</td>
                <td className="so-sub cc-mono">{h.ips.length ? h.ips.slice(0, 3).join(", ") : "does not resolve"}{h.ips.length > 3 ? ` +${h.ips.length - 3}` : ""}</td>
                <td>
                  {h.live ? <Status tone="ok">{[h.https_status && `HTTPS ${h.https_status}`, h.http_status && `HTTP ${h.http_status}`].filter(Boolean).join(" · ")}</Status> : h.probe_note ? <span className="so-sub">{h.probe_note}</span> : <span className="cc-muted">—</span>}
                  {h.server ? <span className="so-sub" style={{ display: "block" }}>{h.server}</span> : null}
                </td>
                <td className="so-sub">{h.sources.join(", ")}</td>
                <td className="so-sub">{fmtTime(h.first_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {hosts && !list.length ? <Empty>{hosts.length ? "No hosts match." : "No hosts yet. Discovery runs in the background."}</Empty> : null}
    </>
  );
}

export default function Easm({ user }) {
  const [domains, reload, error] = useLoad(() => api.get("/easm/domains").then((r) => r.data), [], 15000);
  const [notice, setNotice, run] = useNotice();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState(null);
  const operate = canOperate(user);
  const admin = isAdmin(user);
  const open = params.get("domain");

  if (error === "forbidden") return <Forbidden title="Attack surface" />;

  const save = async (body, id) => {
    const res = await run(() => (id ? api.put(`/easm/domains/${id}`, body) : api.post("/easm/domains", body)), id ? "Saved." : "Domain added. Discovery is running.");
    if (res) { setEditing(null); reload(); }
  };
  const selected = (domains || []).find((d) => d.id === open);

  return (
    <Page title="External attack surface" tools={<button type="button" className="cc-btn" onClick={reload}>Refresh</button>}>
      <Notice notice={notice || (error ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />
      <Panel title="Watched domains">
        <p className="an-note">Discovery reads public certificate-transparency logs and DNS, so it finds forgotten sub-domains without touching them. Only hosts inside the authorized scope are probed; everything is listed so you can widen the scope deliberately.</p>
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Domain</th><th scope="col">Hosts</th><th scope="col">Last discovery</th><th scope="col">Schedule</th>{operate ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {(domains || []).map((d) => (editing === d.id ? (
                <tr key={d.id}><td colSpan={5}><div className="op-form"><DomainForm editing initial={d} onSave={(b) => save(b, d.id)} onCancel={() => setEditing(null)} /></div></td></tr>
              ) : (
                <tr key={d.id} className={open === d.id ? "is-open" : ""}>
                  <td>
                    <button type="button" className="mc-issue" aria-expanded={open === d.id} onClick={() => setParams(open === d.id ? {} : { domain: d.id })}>
                      <span aria-hidden="true" className="mc-caret">{open === d.id ? "▾" : "▸"}</span>
                      <span className="cc-mono">{d.domain}</span>
                    </button>
                  </td>
                  <td>{d.hosts}<span className="so-sub" style={{ display: "block" }}>{d.live} live web</span></td>
                  <td>
                    {d.running ? <Status tone="warn">Running…</Status> : d.last_status ? <Status tone={d.last_status === "ok" ? "ok" : "bad"}>{d.last_status}</Status> : <span className="cc-muted">never</span>}
                    <span className="so-sub" style={{ display: "block" }}>{d.last_run_at ? fmtAgo(d.last_run_at) : ""}{d.last_message ? ` · ${d.last_message}` : ""}</span>
                  </td>
                  <td className="so-sub">{!d.enabled ? "paused" : d.interval_hours ? `every ${d.interval_hours >= 24 ? `${d.interval_hours / 24} day(s)` : `${d.interval_hours} h`}` : "on demand"}</td>
                  {operate ? (
                    <td>
                      <div className="cx-actions">
                        <button type="button" className="cc-btn" disabled={d.running} onClick={() => run(() => api.post(`/easm/domains/${d.id}/run`), (r) => r.data.message).then((r) => r && reload())}>Discover now</button>
                        <button type="button" className="cc-btn" onClick={() => setEditing(d.id)}>Settings</button>
                        {admin ? <ConfirmButton confirmText="Stop watching?" onConfirm={() => run(() => api.delete(`/easm/domains/${d.id}`), (r) => r.data.message).then((r) => r && reload())}>Remove</ConfirmButton> : null}
                      </div>
                    </td>
                  ) : null}
                </tr>
              )))}
            </tbody>
          </table>
        </div>
        {domains && !domains.length ? <Empty>No domains watched yet.</Empty> : null}
        {operate ? (
          <details className="op-form" open={editing === "new"} onToggle={(ev) => setEditing(ev.currentTarget.open ? "new" : null)}>
            <summary>Watch a domain</summary>
            {editing === "new" ? <DomainForm initial={blank} onSave={(b) => save(b)} /> : null}
          </details>
        ) : null}
      </Panel>
      {selected ? (
        <Panel title={`Hosts under ${selected.domain}`}>
          <Hosts domain={selected} />
        </Panel>
      ) : null}
    </Page>
  );
}
