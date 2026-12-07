import { Fragment, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import api, { errText } from "../api/client";
import { Empty, Forbidden, Notice, Page, Panel, Sev, Status } from "../components/kit";
import { fmtTime, saveBlob, useLoad } from "../components/kitUtils";

const STATUS = {
  fail: ["bad", "Fail"], accepted_risk: ["warn", "Accepted risk"], pass: ["ok", "Pass"],
  not_tested: ["warn", "Not tested"], manual: ["warn", "Manual"],
};

function ScoreBar({ s }) {
  const total = s.controls || 1;
  const pct = (n) => `${(100 * n) / total}%`;
  return (
    <>
      <div className="cx-bar" role="img" aria-label={`${s.pass} pass, ${s.fail} fail, ${s.accepted_risk} accepted risk, ${s.not_tested + s.manual} not tested or manual`}>
        <span className="is-pass" style={{ width: pct(s.pass) }} />
        <span className="is-accepted" style={{ width: pct(s.accepted_risk) }} />
        <span className="is-fail" style={{ width: pct(s.fail) }} />
        <span className="is-untested" style={{ width: pct(s.not_tested + s.manual) }} />
      </div>
      <div className="cx-legend">
        <span><i style={{ background: "var(--nw-ok)" }} />{s.pass} pass</span>
        <span><i style={{ background: "var(--nw-sev-medium)" }} />{s.accepted_risk} accepted risk</span>
        <span><i style={{ background: "var(--nw-sev-critical)" }} />{s.fail} fail</span>
        <span><i style={{ background: "#3a4656" }} />{s.not_tested} not tested · {s.manual} manual</span>
      </div>
    </>
  );
}

export default function Compliance() {
  const [params, setParams] = useSearchParams();
  const [packs, , packsError] = useLoad(() => api.get("/compliance/packs").then((r) => r.data));
  const pack = params.get("pack") || (packs && packs[0]?.id) || "";
  const days = Number(params.get("days") || 90);
  const targets = params.get("targets") || "";
  const [draftTargets, setDraftTargets] = useState(targets);
  const [report, , reportError] = useLoad(
    () => (pack ? api.get(`/compliance/packs/${pack}/report`, { params: { days, targets: targets || undefined } }).then((r) => r.data) : Promise.resolve(null)),
    [pack, days, targets],
  );
  const [show, setShow] = useState("all");
  const [open, setOpen] = useState(null);
  const [notice, setNotice] = useState(null);

  const controls = useMemo(() => (report?.controls || []).filter((c) => show === "all" || c.status === show), [report, show]);

  if (packsError === "forbidden" || reportError === "forbidden") return <Forbidden title="Compliance" />;

  const update = (next) => setParams({ pack, days: String(days), ...(targets ? { targets } : {}), ...next });
  const exportAs = async (format) => {
    try {
      const res = await api.get(`/compliance/packs/${pack}/report`, { params: { days, targets: targets || undefined, format }, responseType: "blob" });
      saveBlob(res, `${pack}.${format}`);
    } catch (err) {
      setNotice({ ok: false, text: errText(err, "Export failed.") });
    }
  };
  const s = report?.summary;

  return (
    <Page title="Compliance" tools={pack ? (
      <>
        <button type="button" className="cc-btn" onClick={() => exportAs("csv")}>Export CSV</button>
        <button type="button" className="cc-btn cc-btn--primary" onClick={() => exportAs("pdf")}>Export PDF</button>
      </>
    ) : null}>
      <Notice notice={notice || (reportError && reportError !== "forbidden" ? { ok: false, text: reportError } : null)} onClose={() => setNotice(null)} />
      <Panel title="Framework">
        <form className="cx-filters" onSubmit={(e) => { e.preventDefault(); update({ targets: draftTargets.trim() }); }}>
          <label>Pack
            <select className="so-input" value={pack} onChange={(e) => update({ pack: e.target.value })}>
              {(packs || []).map((p) => <option key={p.id} value={p.id}>{p.name} {p.version}</option>)}
            </select>
          </label>
          <label>Evidence window
            <select className="so-input" value={days} onChange={(e) => update({ days: e.target.value })}>
              {[30, 90, 180, 365].map((d) => <option key={d} value={d}>Last {d} days</option>)}
            </select>
          </label>
          <label>Targets (optional)
            <input className="so-input" style={{ minWidth: 260 }} value={draftTargets} onChange={(e) => setDraftTargets(e.target.value)} placeholder="all — or e.g. shop.example.com, 10.0.0.0/24" />
          </label>
          <button type="submit" className="cc-btn">Apply</button>
        </form>
        {report ? <p className="an-note">{report.pack.description} {report.disclaimer}</p> : null}
      </Panel>

      {report ? (
        <div className="cx-grid">
          <Panel title="Score">
            <p className="cx-score">{s.score == null ? "—" : `${s.score}%`}</p>
            <p className="so-sub">{s.score == null ? "No scan in the window tests these controls." : `of ${s.pass + s.fail + s.accepted_risk} tested controls (pass + accepted risk)`}</p>
            <ScoreBar s={s} />
          </Panel>
          <Panel title={`Evidence (${report.scans.length} scans)`}>
            <ul className="cc-list op-scroll">
              {report.scans.slice(0, 30).map((scan) => (
                <li key={scan.id}><span className="an-overdue__main"><span>{scan.name}</span><span className="so-sub">{scan.target} · {scan.kinds.join(", ")} · {fmtTime(scan.finished_at)}</span></span></li>
              ))}
              {!report.scans.length ? <li className="cc-empty">No completed scan in this window{targets ? " for these targets" : ""}. <Link to="/scans">Run one</Link>.</li> : null}
            </ul>
          </Panel>
        </div>
      ) : null}

      {report ? (
        <Panel title={`Controls (${report.controls.length})`}>
          <div className="mc-filters">
            <div className="cc-range" role="group" aria-label="Filter controls">
              {[["all", "All"], ["fail", "Fail"], ["accepted_risk", "Accepted risk"], ["pass", "Pass"], ["not_tested", "Not tested"], ["manual", "Manual"]].map(([k, l]) => (
                <button key={k} type="button" aria-pressed={show === k} onClick={() => setShow(k)}>{l}</button>
              ))}
            </div>
          </div>
          <div className="so-table-wrap">
            <table className="so-table">
              <thead><tr><th scope="col">Control</th><th scope="col">Status</th><th scope="col">Findings</th><th scope="col">Evidence</th></tr></thead>
              <tbody>
                {controls.map((c) => (
                  <Fragment key={c.id}>
                    <tr>
                      <td>
                        <button type="button" className="mc-issue" aria-expanded={open === c.id} disabled={!c.findings.length} onClick={() => setOpen(open === c.id ? null : c.id)}>
                          <span aria-hidden="true" className="mc-caret">{c.findings.length ? (open === c.id ? "▾" : "▸") : "·"}</span>
                          <span><span className="cc-mono">{c.id}</span> {c.title}{c.note ? <span className="so-sub" style={{ display: "block" }}>{c.note}</span> : null}</span>
                        </button>
                      </td>
                      <td><Status tone={STATUS[c.status][0]}>{STATUS[c.status][1]}</Status></td>
                      <td>{c.finding_count || "—"}</td>
                      <td className="so-sub">{c.evidence_scans ? `${c.evidence_scans} scan(s), last ${fmtTime(c.last_evidence_at)}` : c.status === "manual" ? "process control" : "no scan covers it"}</td>
                    </tr>
                    {open === c.id ? (
                      <tr className="mc-detail-row">
                        <td colSpan={4}>
                          <ul className="cc-list">
                            {c.findings.map((f) => (
                              <li key={f.id}><span className="an-overdue__main"><span><Sev value={f.severity} /> <Link to={`/findings/${f.id}`}>{f.title}</Link></span><span className="so-sub">{f.target || ""} · {f.status}</span></span></li>
                            ))}
                          </ul>
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
          {!controls.length ? <Empty>No controls with this status.</Empty> : null}
        </Panel>
      ) : !packs ? <Empty>Loading…</Empty> : null}
    </Page>
  );
}
