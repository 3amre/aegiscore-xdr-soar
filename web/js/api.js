/**
 * AegisCore XDR & SOAR - Typed Fetch API client, HMAC-SHA256 auth manager, and SSE helper.
 */

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export class AegisApiClient {
  constructor() {
    this.token = null;
    this.user = { username: "", role: "", display_name: "" };
    this.eventSource = null;
  }

  isAuthenticated() {
    return Boolean(this.token);
  }

  clearSession() {
    this.token = null;
    this.user = { username: "", role: "", display_name: "" };
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
  }

  async login(username, password) {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Authentication failed (${res.status})`);
    }
    this.token = data.token;
    this.user = {
      username: data.username,
      role: data.role,
      display_name: data.display_name,
    };
    return data;
  }

  async request(method, path, body = null) {
    if (!this.token) {
      throw new Error("Not authenticated");
    }
    const opts = {
      method,
      headers: {
        Authorization: `Bearer ${this.token}`,
      },
    };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  getDashboard() {
    return this.request("GET", "/api/dashboard");
  }

  getGraph(sourceAssetId = "") {
    const q = sourceAssetId ? `?source=${encodeURIComponent(sourceAssetId)}` : "";
    return this.request("GET", `/api/graph${q}`);
  }

  simulateEdgeCut(sourceAssetId, blockedEdgeIds) {
    return this.request("POST", "/api/graph/simulate-cut", {
      source_asset_id: sourceAssetId,
      blocked_edge_ids: blockedEdgeIds,
    });
  }

  getIncidents() {
    return this.request("GET", "/api/incidents");
  }

  getTelemetry(eventType = "ALL", limit = 80) {
    return this.request(
      "GET",
      `/api/telemetry?event_type=${encodeURIComponent(eventType)}&limit=${encodeURIComponent(limit)}`
    );
  }

  getAnalytics() {
    return this.request("GET", "/api/analytics");
  }

  getRules() {
    return this.request("GET", "/api/rules");
  }

  testRule(rulePayload) {
    return this.request("POST", "/api/rules/test", rulePayload);
  }

  saveRule(rulePayload) {
    return this.request("POST", "/api/rules", rulePayload);
  }

  runCorrelation() {
    return this.request("POST", "/api/correlate", {});
  }

  runSimulation(scenario) {
    return this.request("POST", "/api/sim/run", { scenario });
  }

  getPlaybooks() {
    return this.request("GET", "/api/soar/playbooks");
  }

  proposePlaybook(payload) {
    return this.request("POST", "/api/soar/propose", payload);
  }

  executePlaybook(playbookId) {
    return this.request("POST", "/api/soar/execute", { playbook_id: playbookId });
  }

  rollbackPlaybook(playbookId) {
    return this.request("POST", "/api/soar/rollback", { playbook_id: playbookId });
  }

  getLedger(limit = 80) {
    return this.request("GET", `/api/ledger?limit=${limit}`);
  }

  verifyLedger() {
    return this.request("GET", "/api/ledger/verify");
  }

  runTamperProbe() {
    return this.request("POST", "/api/ledger/tamper-test", {});
  }

  getArtifacts() {
    return this.request("GET", "/api/artifacts");
  }

  subscribeStream(onTick, onStatusChange) {
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
    if (!this.token) return;
    const url = `/api/stream?token=${encodeURIComponent(this.token)}`;
    const es = new EventSource(url);
    this.eventSource = es;

    es.onopen = () => {
      if (onStatusChange) onStatusChange(true);
    };
    es.addEventListener("telemetry_tick", (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        if (onTick) onTick(parsed);
      } catch (_) {
        // ignore malformed JSON
      }
    });
    es.onerror = () => {
      if (onStatusChange) onStatusChange(false);
    };
  }
}
