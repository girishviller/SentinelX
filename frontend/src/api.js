const API_BASE = import.meta.env.VITE_API_BASE_URL || "";
const TOKEN_KEY = "sentinelx_token";

async function request(path, options = {}) {
  const token = localStorage.getItem(TOKEN_KEY);
  const response = await fetch(`${API_BASE}/api${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers
    },
    ...options
  });

  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || "Request failed");
  }
  return data;
}

async function download(path, filename) {
  const token = localStorage.getItem(TOKEN_KEY);
  const response = await fetch(`${API_BASE}/api${path}`, {
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });
  if (!response.ok) {
    const data = await response.json();
    throw new Error(data.error || "Download failed");
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function getStoredToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function storeToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

export function login(credentials) {
  return request("/auth/login", {
    method: "POST",
    body: JSON.stringify(credentials)
  });
}

export function logout() {
  return request("/auth/logout", {
    method: "POST"
  });
}

export function getCurrentUser() {
  return request("/auth/me");
}

export function getDashboard() {
  return request("/dashboard");
}

export function getAlerts(filters = {}) {
  const params = new URLSearchParams();
  Object.entries(filters).forEach(([key, value]) => {
    if (value) {
      params.set(key, value);
    }
  });
  return request(`/alerts${params.toString() ? `?${params}` : ""}`);
}

export function updateAlertStatus(id, status) {
  return request(`/alerts/${id}/status`, {
    method: "PATCH",
    body: JSON.stringify({ status })
  });
}

export function getTrafficLogs(filters = {}) {
  const params = new URLSearchParams();
  Object.entries(filters).forEach(([key, value]) => {
    if (value) {
      params.set(key, value);
    }
  });
  return request(`/traffic${params.toString() ? `?${params}` : ""}`);
}

export function getReportSummary() {
  return request("/reports/summary");
}

export function analyzeEmail(payload) {
  return request("/email/analyze", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function getEmailScans() {
  return request("/email/scans");
}

export function analyzeWebsite(payload) {
  return request("/website/analyze", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function getWebsiteScans() {
  return request("/website/scans");
}

export function getAlertNotes(alertId) {
  return request(`/alerts/${alertId}/notes`);
}

export function addAlertNote(alertId, note) {
  return request(`/alerts/${alertId}/notes`, {
    method: "POST",
    body: JSON.stringify({ note })
  });
}

export function getBlocklist() {
  return request("/blocklist");
}

export function addBlocklistEntry(payload) {
  return request("/blocklist", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function deleteBlocklistEntry(id) {
  return request(`/blocklist/${id}`, {
    method: "DELETE"
  });
}

export function getUsers() {
  return request("/users");
}

export function createUser(payload) {
  return request("/users", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function updateUser(id, payload) {
  return request(`/users/${id}`, {
    method: "PATCH",
    body: JSON.stringify(payload)
  });
}

export function downloadAlertsCsv() {
  return download("/exports/alerts.csv", "sentinelx-alerts.csv");
}

export function downloadTrafficCsv() {
  return download("/exports/traffic.csv", "sentinelx-traffic.csv");
}

export function submitTraffic(payload) {
  return request("/traffic", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}
