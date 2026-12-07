import axios from "axios";

const fallbackBaseURL = typeof window !== "undefined"
  ? "/api"
  : "http://localhost:8000";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || fallbackBaseURL,
});

api.interceptors.request.use((config) => {
  const token = window.localStorage.getItem("vapt_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  // Platform operators can act for one customer organisation (the server ignores this for others).
  const tenant = window.localStorage.getItem("vapt_tenant");
  if (token && tenant) {
    config.headers["X-Tenant-ID"] = tenant;
  }
  return config;
});

// When the server rejects our token (expired, revoked, user deactivated), drop it and tell the
// app once, so it returns to the sign-in screen instead of polling with a dead session.
api.interceptors.response.use(
  (response) => response,
  (error) => {
    const url = error?.config?.url || "";
    if (error?.response?.status === 401 && !url.includes("/auth/login") && window.localStorage.getItem("vapt_token")) {
      window.localStorage.removeItem("vapt_token");
      window.dispatchEvent(new CustomEvent("vapt:session-ended"));
    }
    // The organisation picked in the switcher was removed or suspended: fall back to all organisations.
    if (error?.response?.status === 400 && String(error?.response?.data?.detail || "").includes("X-Tenant-ID")) {
      window.localStorage.removeItem("vapt_tenant");
      window.dispatchEvent(new CustomEvent("vapt:tenant-changed"));
    }
    return Promise.reject(error);
  },
);

export const errText = (err, fallback = "That didn't work.") => {
  const detail = err?.response?.data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((d) => (typeof d === "string" ? d : d.msg || JSON.stringify(d))).join(", ");
  return fallback;
};

export default api;
