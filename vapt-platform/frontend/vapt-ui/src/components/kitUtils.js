/* Helpers shared by the management pages: formatting, role checks and data-loading hooks. */
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

import { errText } from "../api/client";

export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString([], {
  day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
}) : "—");

export const fmtAgo = (iso) => {
  if (!iso) return "never";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.max(s, 0)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};

/** "YYYY-MM-DD" from a date input -> ISO timestamp for the end of that day in the user's time zone. */
export function endOfLocalDay(day) {
  return day ? new Date(`${day}T23:59:59`).toISOString() : null;
}

/** ISO timestamp -> "YYYY-MM-DD" in the user's time zone (for date inputs). */
export function localDay(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function isAdmin(user) {
  return String(user?.role || "").toLowerCase() === "admin";
}

export function canOperate(user) {
  const role = String(user?.role || "").toLowerCase().replace(/[\s_-]/g, "");
  return ["admin", "administrator", "analyst", "securityengineer", "engineer"].includes(role);
}

export function isOperatorOrg(user) {
  return (user?.tenant_id || "default") === "default";
}

/** run(fn, okText) shows the outcome; okText may be a function of the response. Returns the response or null. */
export function useNotice() {
  const [notice, setNotice] = useState(null);
  const run = useCallback(async (fn, okText, failText) => {
    try {
      const res = await fn();
      if (okText) setNotice({ ok: true, text: typeof okText === "function" ? okText(res) : okText });
      return res || true;
    } catch (err) {
      setNotice({ ok: false, text: errText(err, failText || "That didn't work.") });
      return null;
    }
  }, []);
  return [notice, setNotice, run];
}

/** Load data once and on demand; poll while `pollMs` is set and the tab is visible. */
export function useLoad(loader, deps = [], pollMs = 0) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const loaderRef = useRef(loader);
  useLayoutEffect(() => {
    loaderRef.current = loader;
  });
  const reload = useCallback(async () => {
    try {
      setData(await loaderRef.current());
      setError(null);
    } catch (err) {
      setError(err?.response?.status === 403 ? "forbidden" : errText(err, "Couldn't load this page. Check that the API is running."));
    }
  }, []);
  useEffect(() => {
    const first = window.setTimeout(reload, 0);
    let timer = null;
    if (pollMs) timer = window.setInterval(() => { if (!document.hidden) reload(); }, pollMs);
    return () => {
      window.clearTimeout(first);
      if (timer) window.clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload, pollMs, ...deps]);
  return [data, reload, error, setData];
}

/** Save a blob response as a file. */
export function saveBlob(res, fallbackName) {
  const disposition = res.headers?.["content-disposition"] || "";
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const url = window.URL.createObjectURL(res.data);
  const a = document.createElement("a");
  a.href = url;
  a.download = match ? match[1] : fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(url), 1000);
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
