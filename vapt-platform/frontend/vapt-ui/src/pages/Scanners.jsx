import api from "../api/client";
import { ConfirmButton, Empty, Forbidden, Notice, Page, Panel, Status } from "../components/kit";
import { canOperate, fmtAgo, isAdmin, useLoad, useNotice } from "../components/kitUtils";

const TONE = { online: "ok", draining: "warn", offline: "bad", stopped: "warn" };
const TOOL = { openvas: "network", zap: "web", mobsf: "mobile" };

export default function Scanners({ user }) {
  const [nodes, reloadNodes, error] = useLoad(() => api.get("/scanners/nodes").then((r) => r.data), [], 10000);
  const [queue, reloadQueue] = useLoad(() => api.get("/scanners/queue").then((r) => r.data), [], 10000);
  const [notice, setNotice, run] = useNotice();
  const admin = isAdmin(user);
  const operate = canOperate(user);

  if (error === "forbidden") return <Forbidden title="Scanner nodes" text="Scanner nodes are visible to administrators and analysts." />;

  const reload = () => { reloadNodes(); reloadQueue(); };
  const act = (fn, ok) => run(fn, ok).then((r) => { if (r) reload(); });
  const live = (nodes || []).filter((n) => n.status === "online" || n.status === "draining");
  const gone = (nodes || []).filter((n) => !(n.status === "online" || n.status === "draining"));

  return (
    <Page title="Scanner nodes" tools={<button type="button" className="cc-btn" onClick={reload}>Refresh</button>}>
      <Notice notice={notice || (error ? { ok: false, text: error } : null)} onClose={() => setNotice(null)} />
      <div className="cc-kpis">
        <div className="cc-kpi cc-kpi--live"><span>Nodes online</span><strong>{queue ? queue.nodes_online : "—"}</strong></div>
        <div className="cc-kpi"><span>Running scans</span><strong>{queue ? `${queue.running}/${queue.capacity}` : "—"}</strong></div>
        <div className={`cc-kpi${queue?.waiting?.length ? " cc-kpi--hot" : ""}`}><span>Waiting in queue</span><strong>{queue ? queue.waiting.length : "—"}</strong></div>
      </div>

      <Panel title="Nodes">
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">Node</th><th scope="col">Status</th><th scope="col">Runs</th><th scope="col">Load</th><th scope="col">Heartbeat</th>{admin ? <th scope="col"><span className="cx-sr">Actions</span></th> : null}</tr></thead>
            <tbody>
              {[...live, ...gone].map((n) => (
                <tr key={n.id}>
                  <td>{n.name}<span className="so-sub cc-mono" style={{ display: "block" }}>{n.mode}{n.version ? ` · v${n.version}` : ""}</span></td>
                  <td><Status tone={TONE[n.status] || "warn"}>{n.status}</Status></td>
                  <td className="so-sub">
                    {(n.tools || []).map((t) => TOOL[t] || t).join(", ") || "—"}
                    <span style={{ display: "block" }}>{n.labels?.length ? `labels: ${n.labels.join(", ")}${n.only_labeled ? " (labelled scans only)" : ""}` : "no labels"}</span>
                  </td>
                  <td>
                    {n.running}/{n.max_concurrent}
                    {n.scans?.length ? <span className="so-sub" style={{ display: "block" }}>{n.scans.map((s) => s.name).join(", ")}</span> : null}
                  </td>
                  <td className="so-sub">{fmtAgo(n.last_heartbeat_at)}</td>
                  {admin ? (
                    <td>
                      <div className="cx-actions">
                        {n.status === "online" || n.status === "draining" ? (
                          <button type="button" className="cc-btn" onClick={() => act(() => api.post(`/scanners/nodes/${n.id}/drain`, { draining: !n.draining }), (r) => r.data.message)}>{n.draining ? "Resume" : "Drain"}</button>
                        ) : (
                          <ConfirmButton confirmText="Remove from list?" onConfirm={() => act(() => api.delete(`/scanners/nodes/${n.id}`), (r) => r.data.message)}>Remove</ConfirmButton>
                        )}
                      </div>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {nodes && !nodes.length ? <Empty>No scanner node has registered yet. The API runs an embedded node unless SCANNER_MODE=off.</Empty> : null}
        <p className="an-note">Drain a node before maintenance: it finishes its scans and takes no new ones. A node that stops heart-beating loses its scans after the lease expires and another node resumes them. Dedicated nodes: see docs/operations.md, "Scan queue and scanner nodes".</p>
      </Panel>

      <Panel title="Queue">
        <div className="so-table-wrap">
          <table className="so-table">
            <thead><tr><th scope="col">#</th><th scope="col">Scan</th><th scope="col">Target</th><th scope="col">Waiting because</th><th scope="col">Priority</th></tr></thead>
            <tbody>
              {(queue?.waiting || []).map((s) => (
                <tr key={s.id}>
                  <td>{s.position}</td>
                  <td>{s.name}<span className="so-sub" style={{ display: "block" }}>{TOOL[s.tool] || s.tool}{s.node_label ? ` · label "${s.node_label}"` : ""}{s.attempts ? ` · attempt ${s.attempts + 1}` : ""} · queued {fmtAgo(s.created_at)}</span></td>
                  <td className="cc-mono">{s.target}</td>
                  <td className="so-sub">{s.reason}</td>
                  <td>
                    {operate ? (
                      <span className="cx-actions" style={{ justifyContent: "flex-start" }}>
                        <button type="button" className="cc-btn" aria-label={`Raise priority of ${s.name}`} disabled={s.priority >= 10} onClick={() => act(() => api.put(`/scanners/queue/${s.id}/priority`, { priority: s.priority + 1 }))}>▲</button>
                        <span className="cc-mono">{s.priority}</span>
                        <button type="button" className="cc-btn" aria-label={`Lower priority of ${s.name}`} disabled={s.priority <= -10} onClick={() => act(() => api.put(`/scanners/queue/${s.id}/priority`, { priority: s.priority - 1 }))}>▼</button>
                      </span>
                    ) : s.priority}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {queue && !queue.waiting.length ? <Empty>Nothing is waiting: every queued scan has a scanner.</Empty> : null}
      </Panel>
    </Page>
  );
}
