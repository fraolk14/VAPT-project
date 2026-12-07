import { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";

import api from "../api/client";
import NotificationBell from "./NotificationBell";

const PRIMARY = [
  { to: "/", label: "Overview", end: true },
  { to: "/findings", label: "Findings" },
  { to: "/scans", label: "Scans" },
  { to: "/assets", label: "Targets" },
  { to: "/agent-management", label: "Agents" },
  { to: "/reports", label: "Reports" },
];

function secondaryItems() {
  return [
    { to: "/insights", label: "Analytics" },
    { to: "/hosts", label: "Hosts" },
    { to: "/easm", label: "Attack surface" },
    { to: "/compliance", label: "Compliance" },
    { to: "/reports/delta", label: "Delta report" },
    { to: "/ai-remediation", label: "AI remediation" },
    { to: "/attack-map", label: "Attack map" },
    { to: "/threat-intelligence", label: "Threat intelligence" },
    { to: "/shadow-it", label: "Shadow IT" },
    { to: "/misconfigurations", label: "Misconfigurations" },
    { to: "/unauthorized-software", label: "Unauthorized software" },
    { to: "/integrations", label: "Integrations" },
  ];
}

function manageItems(user) {
  const role = user?.role;
  const operator = (user?.tenant_id || "default") === "default";
  const items = [
    { to: "/scope", label: "Authorized scope" },
    { to: "/schedules", label: "Scheduled scans" },
    { to: "/credentials", label: "Scan credentials" },
  ];
  if (role === "admin" || role === "analyst") {
    items.push({ to: "/connectors", label: "Connectors" });
    if (operator) items.push({ to: "/scanners", label: "Scanner nodes" });
  }
  if (role === "admin") {
    items.push({ to: "/admin", label: "Users & access" });
    if (operator) items.push({ to: "/organisations", label: "Organisations" });
  }
  return items;
}

/** Platform operators can work on behalf of one customer organisation (X-Tenant-ID). */
function TenantSwitcher({ user }) {
  const [tenants, setTenants] = useState([]);
  const [current, setCurrent] = useState(() => window.localStorage.getItem("vapt_tenant") || "");
  const operator = (user?.tenant_id || "default") === "default";

  useEffect(() => {
    if (!operator) return undefined;
    let alive = true;
    const load = () => api.get("/operations/tenants").then((r) => { if (alive) setTenants(r.data || []); }).catch(() => {});
    const onChanged = () => { setCurrent(window.localStorage.getItem("vapt_tenant") || ""); load(); };
    load();
    window.addEventListener("vapt:tenants-updated", load);
    window.addEventListener("vapt:tenant-changed", onChanged);
    return () => {
      alive = false;
      window.removeEventListener("vapt:tenants-updated", load);
      window.removeEventListener("vapt:tenant-changed", onChanged);
    };
  }, [operator]);

  if (!operator || tenants.length < 2) return null;
  const choose = (value) => {
    if (value) window.localStorage.setItem("vapt_tenant", value);
    else window.localStorage.removeItem("vapt_tenant");
    setCurrent(value);
    window.location.reload();  // every page reloads its data for the chosen organisation
  };
  return (
    <label className={`cx-tenant${current ? " is-scoped" : ""}`} title="Work on behalf of one organisation">
      <span>Org</span>
      <select value={current} onChange={(e) => choose(e.target.value)} aria-label="Organisation">
        <option value="">All organisations</option>
        {tenants.filter((t) => t.status === "active").map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
      </select>
    </label>
  );
}

function Menu({ label, items, location }) {
  const ref = useRef(null);
  const [open, setOpen] = useState(false);
  const active = items.some((item) => location.pathname.startsWith(item.to));
  useEffect(() => {
    if (!open) return undefined;
    const onPointer = (event) => {
      if (ref.current && !ref.current.contains(event.target)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);
  return (
    <details ref={ref} className={active ? "nw-more is-active" : "nw-more"} open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        {label}
        <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
          <path d="M3 4.5l3 3 3-3" stroke="currentColor" strokeWidth="1.5" fill="none" strokeLinecap="round" />
        </svg>
      </summary>
      <div className="nw-more__menu">
        {items.map((item) => (
          <NavLink key={item.to} to={item.to} end className={linkClass} onClick={() => setOpen(false)}>
            {item.label}
          </NavLink>
        ))}
      </div>
    </details>
  );
}

function engineSummary(integrations) {
  const entries = Object.values(integrations || {});
  if (!entries.length) return { label: "Checking engines", tone: "" };
  const up = entries.filter((entry) => entry && entry.healthy).length;
  return { label: `${up}/${entries.length} engines up`, tone: up === entries.length ? "nw-dot--ok" : "nw-dot--warn" };
}

const linkClass = ({ isActive }) => (isActive ? "nw-nav__link active" : "nw-nav__link");

export default function Navbar({ user, onLogout, integrations }) {
  const location = useLocation();
  const secondary = secondaryItems();
  const manage = manageItems(user);
  const engines = engineSummary(integrations);

  return (
    <header className="nw-header">
      <a className="nw-skip" href="#main-content">Skip to content</a>
      <div className="nw-header__inner">
        <Link to="/" className="nw-brand" aria-label="Vapticom overview">
          <svg width="22" height="22" viewBox="0 0 22 22" aria-hidden="true">
            <circle cx="11" cy="11" r="9" stroke="var(--nw-accent)" strokeWidth="2" fill="none" />
            <circle cx="11" cy="11" r="3" fill="var(--nw-accent)" />
          </svg>
          VAPTICOM
        </Link>

        <nav className="nw-nav" aria-label="Primary">
          {PRIMARY.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end} className={linkClass}>
              {item.label}
            </NavLink>
          ))}
          <Menu label="More" items={secondary} location={location} />
          <Menu label="Manage" items={manage} location={location} />
        </nav>

        <div className="nw-header__tools">
          <TenantSwitcher user={user} />
          <span className="nw-engines" title="Scanner engine health">
            <span className={`nw-dot ${engines.tone}`} />
            {engines.label}
          </span>
          <Link to="/scans" className="nw-btn nw-btn--accent">+ Launch scan</Link>
          <NotificationBell />
          <span className="nw-user">
            <Link to="/account" className="nw-user__link" title="My account: password, two-step sign-in, sessions">{user?.username || "Operator"}</Link>
            <button type="button" className="nw-btn nw-btn--ghost" onClick={onLogout}>
              Sign out
            </button>
          </span>
        </div>
      </div>
    </header>
  );
}
