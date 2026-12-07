import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import api, { errText } from "../api/client";
import { Empty, Notice, Page, Panel, Sev, Status } from "../components/kit";
import { SEVERITIES, fmtTime, saveBlob, useLoad } from "../components/kitUtils";

function Items({ items, kind }) {
  if (!items.length) return <Empty>{kind === "new" ? "No new findings." : kind === "fixed" ? "Nothing was fixed." : "Nothing in common."}</Empty>;
  return (
    <div className="so-table-wrap">
      <table className="so-table">
        <thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Where</th><th scope="col">Status</th></tr></thead>
        <tbody>
          {items.map((i) => (
            <tr key={`${kind}-${i.id}`} className={kind === "new" ? "cx-delta-new" : kind === "fixed" ? "cx-delta-fixed" : ""}>
              <td>{kind === "fixed" ? i.title : <Link to={`/findings/${i.id}`}>{i.title}</Link>}{i.cve ? <span className="so-sub cc-mono" style={{ display: "block" }}>{i.cve}</span> : null}</td>
              <td><Sev value={i.severity} />{i.previous_severity ? <span className="so-sub" style={{ display: "block" }}>was {i.previous_severity}</span> : null}</td>
              <td className="cc-mono so-sub">{i.url || `${i.target || ""}${i.port ? `:${i.port}` : ""}`}</td>
              <td className="so-sub">{i.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function DeltaReport() {
  const [params, setParams] = useSearchParams();
  const current = params.get("current") || "";
  const base = params.get("base") || "";
  const [scans] = useLoad(() => api.get("/scans/").then((r) => r.data));
  const [baselines] = useLoad(() => (current ? api.get("/reports/delta/baselines", { params: { current } }).then((r) => r.data) : Promise.resolve([])), [current]);
  const [delta, , error] = useLoad(() => (current ? api.get("/reports/delta", { params: { current, base: base || undefined } }).then((r) => r.data) : Promise.resolve(null)), [current, base]);
  const [tab, setTab] = useState("new");
  const [notice, setNotice] = useState(null);

  const done = (scans || []).filter((s) => ["completed", "failed", "cancelled"].includes(s.status));
  const exportAs = async (format) => {
    try {
      const res = await api.get("/reports/delta", { params: { current, base: base || undefined, format }, responseType: "blob" });
      saveBlob(res, `delta-report.${format}`);
    } catch (err) {
      setNotice({ ok: false, text: errText(err, "Export failed.") });
    }
  };
  const s = delta?.summary;

  return (
    <Page title="Delta report" tools={delta ? (
      <>
        <button type="button" className="cc-btn" onClick={() => exportAs("csv")}>Export CSV</button>
        <button type="button" className="cc-btn cc-btn--primary" onClick={() => exportAs("pdf")}>Export PDF</button>
      </>
    ) : null}>
      <Notice notice={notice || (error && current ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />
      <Panel title="Compare two scans of the same target">
        <div className="cx-filters">
          <label>Scan
            <select className="so-input" value={current} onChange={(e) => setParams(e.target.value ? { current: e.target.value } : {})}>
              <option value="">Choose a scan…</option>
              {done.map((x) => <option key={x.id} value={x.id}>{x.scan_name || x.target} · {x.target} · {fmtTime(x.created_at)}</option>)}
            </select>
          </label>
          <label>Baseline
            <select className="so-input" value={base} disabled={!current} onChange={(e) => setParams({ current, ...(e.target.value ? { base: e.target.value } : {}) })}>
              <option value="">Previous completed scan</option>
              {(baselines || []).map((b) => <option key={b.id} value={b.id}>{b.name} · {b.status} · {fmtTime(b.created_at)}</option>)}
            </select>
          </label>
        </div>
        {!current ? <p className="an-note">Pick a scan to see what changed since the previous scan of the same target: new findings, fixed findings and severity changes.</p> : null}
        {current && baselines && !baselines.length ? <p className="an-note">This target has no earlier scan to compare with yet.</p> : null}
      </Panel>

      {delta ? (
        <>
          {delta.warnings?.map((w) => <p key={w} className="so-error op-notice">{w}</p>)}
          <div className="cc-kpis">
            <div className={`cc-kpi${s.new ? " cc-kpi--hot" : ""}`}><span>New</span><strong>{s.new}</strong><small className="an-kpi-hint">{SEVERITIES.filter((k) => s.new_by_severity[k]).map((k) => `${s.new_by_severity[k]} ${k}`).join(" · ") || "none"}</small></div>
            <div className="cc-kpi cc-kpi--live"><span>Fixed</span><strong>{s.fixed}</strong><small className="an-kpi-hint">{SEVERITIES.filter((k) => s.fixed_by_severity[k]).map((k) => `${s.fixed_by_severity[k]} ${k}`).join(" · ") || "none"}</small></div>
            <div className="cc-kpi"><span>Still open</span><strong>{s.unchanged}</strong><small className="an-kpi-hint">{s.severity_changed} changed severity</small></div>
            <div className="cc-kpi"><span>Trend</span><strong>{s.trend === "better" ? <Status tone="ok">Better</Status> : s.trend === "worse" ? <Status tone="bad">Worse</Status> : <Status tone="warn">Unchanged</Status>}</strong></div>
          </div>
          <p className="an-note">Baseline: {delta.base.name} ({fmtTime(delta.base.finished_at || delta.base.created_at)}, {delta.base.findings} findings) → {delta.current.name} ({fmtTime(delta.current.finished_at || delta.current.created_at)}, {delta.current.findings} findings). False positives are left out.</p>
          <Panel title="Changes" tools={(
            <div className="cc-range" role="group" aria-label="Show">
              {[["new", `New (${s.new})`], ["fixed", `Fixed (${s.fixed})`], ["unchanged", `Still open (${s.unchanged})`]].map(([k, l]) => (
                <button key={k} type="button" aria-pressed={tab === k} onClick={() => setTab(k)}>{l}</button>
              ))}
            </div>
          )}>
            <Items items={delta[tab] || []} kind={tab} />
          </Panel>
        </>
      ) : null}
    </Page>
  );
}
