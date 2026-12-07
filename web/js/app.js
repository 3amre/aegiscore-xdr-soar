/**
 * AegisCore XDR & SOAR — Main Frontend State Controller.
 */

import { AegisApiClient, escapeHtml } from "./api.js";
import { renderEwmaChart, renderMitreHeatmap } from "./charts.js";
import { renderAttackGraph } from "./graph_renderer.js";

const api = new AegisApiClient();

const state = {
  activeView: "topology",
  graphData: null,
  focusSourceId: "",
  simBlockedEdges: new Set(),
  simResult: null,
  rules: [],
  artifacts: [],
  incidents: [],
};

function $(id) {
  return document.getElementById(id);
}

function showError(msg) {
  alert(`AegisCore Error: ${msg}`);
}

function initAuthUI() {
  document.querySelectorAll("[data-role-user]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("login-username").value = btn.dataset.roleUser;
      $("login-password").value = btn.dataset.rolePw;
    });
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = $("login-error");
    errBox.classList.add("hidden");
    try {
      const user = $("login-username").value.trim();
      const pw = $("login-password").value;
      await api.login(user, pw);
      enterAuthenticatedShell();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  });

  $("logout-btn").addEventListener("click", () => {
    api.clearSession();
    $("app-shell").classList.add("hidden");
    $("auth-overlay").classList.remove("hidden");
  });
}

async function enterAuthenticatedShell() {
  $("auth-overlay").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  $("user-badge").textContent = `${api.user.username} (${api.user.role})`;

  // Default custom DSL template in Rule Editor
  if (!$("rule-dsl-input").value.trim()) {
    $("rule-dsl-input").value = JSON.stringify(
      {
        any: [
          {
            all: [
              { field: "event_type", op: "eq", value: "DNS_QUERY" },
              { field: "entropy_score", op: "gte", value: 3.55 },
            ],
          },
          {
            all: [
              { field: "event_type", op: "eq", value: "SMB_LATERAL" },
              { field: "dst_port", op: "in", value: [22, 445, 5985] },
            ],
          },
        ],
      },
      null,
      2
    );
  }

  api.subscribeStream(
    (tick) => {
      $("kpi-events").textContent = tick.events_total;
      $("kpi-incidents").textContent = tick.open_incidents;
    },
    (ok) => {
      const pill = $("sse-pill");
      pill.textContent = ok ? "● STREAM LIVE" : "● POLLING";
      pill.className = ok ? "pill pill-ok" : "pill pill-warn";
    }
  );

  await refreshAll();
}

function initNavigation() {
  $("nav-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-tab");
    if (!btn) return;
    const viewName = btn.dataset.view;
    state.activeView = viewName;

    document.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
  });

  $("refresh-all-btn").addEventListener("click", () => refreshAll());
}

async function refreshAll() {
  if (!api.isAuthenticated()) return;
  try {
    const [dash, graph, incRes, telRes, analytics, rulesRes, pbRes, ledgerRes, artRes] = await Promise.all([
      api.getDashboard(),
      api.getGraph(state.focusSourceId),
      api.getIncidents(),
      api.getTelemetry($("telemetry-type-filter").value, 80),
      api.getAnalytics(),
      api.getRules(),
      api.getPlaybooks(),
      api.getLedger(),
      api.getArtifacts(),
    ]);

    renderKpis(dash.kpis);
    state.graphData = graph;
    state.focusSourceId = graph.focus_source;
    state.incidents = incRes.incidents || [];
    state.rules = rulesRes.rules || [];
    state.artifacts = artRes.artifacts || [];

    populateSelectors(graph.assets, graph.edges);
    await updateGraphAndSimulation();
    renderIncidents(state.incidents);
    renderTelemetry(telRes.events || []);
    renderAnalytics(analytics);
    renderRulesTable(state.rules);
    renderPlaybooks(pbRes.playbooks || []);
    renderLedger(ledgerRes.entries || [], ledgerRes.verification);
    renderArtifacts(state.artifacts);
  } catch (err) {
    console.error("Refresh failed:", err);
  }
}

function renderKpis(kpis) {
  $("kpi-assets").textContent = kpis.total_assets;
  $("kpi-compromised").textContent = kpis.compromised_assets;
  $("kpi-incidents").textContent = kpis.open_incidents;
  $("kpi-events").textContent = kpis.total_events;
  $("kpi-containments").textContent = kpis.active_containments;
  $("kpi-ledger").textContent = kpis.ledger_valid
    ? `VERIFIED (${kpis.ledger_entries})`
    : `TAMPERED!`;
}

function populateSelectors(assets, edges) {
  const srcSelect = $("graph-source-select");
  const curSrc = state.focusSourceId;
  srcSelect.innerHTML = assets
    .map(
      (a) =>
        `<option value="${escapeHtml(a.asset_id)}" ${a.asset_id === curSrc ? "selected" : ""}>${escapeHtml(a.asset_id)} (${escapeHtml(a.compromise_state)})</option>`
    )
    .join("");

  const soarAsset = $("soar-asset-select");
  const prevAsset = soarAsset.value;
  soarAsset.innerHTML = assets
    .map((a) => `<option value="${escapeHtml(a.asset_id)}">${escapeHtml(a.asset_id)} • ${escapeHtml(a.ip_address)}</option>`)
    .join("");
  if (prevAsset) soarAsset.value = prevAsset;

  const soarEdge = $("soar-edge-select");
  const prevEdge = soarEdge.value;
  soarEdge.innerHTML =
    `<option value="">-- Optional Specific ACL Edge --</option>` +
    edges
      .map(
        (e) =>
          `<option value="${escapeHtml(e.edge_id)}">${escapeHtml(e.edge_id)}: ${escapeHtml(e.src_asset_id)} -&gt; ${escapeHtml(e.dst_asset_id)} [${escapeHtml(e.port_spec)}] (${escapeHtml(e.action)})</option>`
      )
      .join("");
  if (prevEdge) soarEdge.value = prevEdge;
}

async function updateGraphAndSimulation() {
  if (!state.graphData) return;
  const blockedList = Array.from(state.simBlockedEdges);
  $("sim-cut-count").textContent = `${blockedList.length} simulated cut${blockedList.length === 1 ? "" : "s"}`;

  let sim = null;
  if (blockedList.length > 0) {
    sim = await api.simulateEdgeCut(state.focusSourceId, blockedList);
  }
  state.simResult = sim;

  const activePaths = sim ? (sim.after?.top_paths || []) : (state.graphData.attack_paths || []);
  const reachable = sim ? (sim.after_reachable_assets || []) : (state.graphData.blast_radius?.reachable_asset_ids || []);

  renderAttackGraph(
    $("attack-graph-wrap"),
    {
      ...state.graphData,
      primary_source_id: state.focusSourceId,
      attack_paths: activePaths,
      blast_radius: {
        ...(state.graphData.blast_radius || {}),
        reachable_asset_ids: reachable,
      },
    },
    {
      selectedSourceId: state.focusSourceId,
      simulatedBlockedEdges: blockedList,
      onSelectAsset: async (asset) => {
        state.focusSourceId = asset.asset_id;
        state.graphData = await api.getGraph(asset.asset_id);
        $("graph-source-select").value = asset.asset_id;
        await updateGraphAndSimulation();
      },
      onSelectEdge: async (edge) => {
        if (state.simBlockedEdges.has(edge.edge_id)) {
          state.simBlockedEdges.delete(edge.edge_id);
        } else {
          state.simBlockedEdges.add(edge.edge_id);
        }
        await updateGraphAndSimulation();
      },
    }
  );

  renderBlastMetrics(state.graphData.blast_radius, sim);
  renderMinCutTable(state.graphData.recommended_cuts || []);
  renderAttackPaths(activePaths || []);
}

function renderBlastMetrics(baseline, sim) {
  const beforePct = baseline.blast_radius_pct;
  const afterPct = sim ? sim.after.blast_radius_pct : beforePct;
  const drop = sim ? sim.delta.blast_radius_drop_pct : 0;
  const exposedJewels = sim
    ? (sim.after_crown_jewels_list || [])
    : (baseline.exposed_crown_jewels || []).map((j) => (typeof j === "string" ? j : j.asset_id));

  $("blast-metrics").innerHTML = `
    <div class="metric-tile">
      <span>Focus Source Node</span>
      <strong class="mono">${escapeHtml(baseline.source_asset_id)}</strong>
    </div>
    <div class="metric-tile">
      <span>Blast Radius (Before -&gt; After)</span>
      <strong style="color:${drop > 0 ? "#34d399" : "#fda4af"}">${beforePct}% -&gt; ${afterPct}% (-${drop}%)</strong>
    </div>
    <div class="metric-tile">
      <span>Reachable VLANs</span>
      <strong class="mono">${escapeHtml(baseline.reachable_vlans.join(", "))}</strong>
    </div>
    <div class="metric-tile">
      <span>Exposed Crown Jewels</span>
      <strong style="color:${exposedJewels.length ? "#fb7185" : "#34d399"}">${exposedJewels.length ? escapeHtml(exposedJewels.join(", ")) : "ISOLATED (0)"}</strong>
    </div>
  `;
}

function renderMinCutTable(cuts) {
  $("min-cut-tbody").innerHTML = cuts
    .map((c) => {
      const isSim = state.simBlockedEdges.has(c.edge_id);
      return `
        <tr>
          <td class="mono">
            <strong>${escapeHtml(c.edge_id)}</strong> ${c.in_min_cut ? '<span class="pill pill-danger">MIN-CUT</span>' : ""}
            <div class="muted">${escapeHtml(c.src_asset_id)} -&gt; ${escapeHtml(c.dst_asset_id)}</div>
          </td>
          <td class="mono">${escapeHtml(c.protocol)}/${escapeHtml(c.port_spec)}</td>
          <td class="mono" style="color:#34d399">-${c.blast_radius_drop_pct}%</td>
          <td class="mono">${c.mitigation_score}</td>
          <td>
            <div style="display:flex;gap:4px;flex-wrap:wrap;">
              <button class="btn btn-ghost btn-xs sim-edge-btn" data-edge="${escapeHtml(c.edge_id)}">${isSim ? "Unblock" : "Sim Cut"}</button>
              <button class="btn btn-primary btn-xs soar-edge-btn" data-edge="${escapeHtml(c.edge_id)}" data-src="${escapeHtml(c.src_asset_id)}">Propose ACL</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("") || `<tr><td colspan="5" class="muted">No active cut candidates.</td></tr>`;

  document.querySelectorAll(".sim-edge-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const eid = btn.dataset.edge;
      if (state.simBlockedEdges.has(eid)) state.simBlockedEdges.delete(eid);
      else state.simBlockedEdges.add(eid);
      await updateGraphAndSimulation();
    });
  });

  document.querySelectorAll(".soar-edge-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const latestInc = state.incidents[0]?.incident_id || null;
        await api.proposePlaybook({
          incident_id: latestInc,
          action_type: "CISCO_ACL_BLOCK",
          target_asset_id: btn.dataset.src,
          target_edge_id: btn.dataset.edge,
        });
        await refreshAll();
        document.querySelector('[data-view="soar"]').click();
      } catch (err) {
        showError(err.message);
      }
    });
  });
}

function renderAttackPaths(paths) {
  $("attack-paths-list").innerHTML = paths
    .map(
      (p) => `
      <div class="path-card">
        <div style="display:flex;justify-content:space-between;">
          <strong>Risk ${p.path_risk_score}/100 (${p.hop_count} hops)</strong>
          <span class="mono muted">Cost ${p.total_cost} | ACLs ${escapeHtml((p.acl_chain || []).join("->"))}</span>
        </div>
        <div class="path-nodes">${escapeHtml((p.node_path || []).join(" -> "))}</div>
      </div>
    `
    )
    .join("") || `<p class="muted">All Crown Jewels isolated from focus node.</p>`;
}

function renderIncidents(incidents) {
  const allStages = ["RECON", "CREDENTIAL_ACCESS", "LATERAL_MOVEMENT", "EXFILTRATION"];
  $("incidents-container").innerHTML = incidents
    .map((inc) => {
      const stageIdx = allStages.indexOf(inc.kill_chain_stage);
      const stageBar = allStages
        .map((st, idx) => `<span class="kc-step ${idx <= stageIdx ? "hit" : ""}">${st}</span>`)
        .join("");

      const evRows = (inc.evidence_events || [])
        .slice(0, 8)
        .map(
          (ev) =>
            `<div class="mono" style="font-size:10.5px;color:#94a3b8;">[${escapeHtml(ev.ts_iso)}] ${escapeHtml(ev.event_type)} ${escapeHtml(ev.src_asset_id)} -&gt; ${escapeHtml(ev.dst_asset_id || "-")} | ${escapeHtml(ev.domain_or_process || "")}</div>`
        )
        .join("");

      return `
        <div class="incident-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <strong>${escapeHtml(inc.incident_id)} • ${escapeHtml(inc.title)}</strong>
            <span class="sev sev-${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)} (${inc.confidence_score}%)</span>
          </div>
          <div class="muted" style="font-size:11px;margin-top:3px;">
            Status: <strong>${escapeHtml(inc.status)}</strong> | Primary: ${escapeHtml(inc.primary_asset_id)} -&gt; Target: ${escapeHtml(inc.target_asset_id)} | MITRE: ${escapeHtml((inc.mitre_techniques || []).join(", "))}
          </div>
          <div class="kc-stages">${stageBar}</div>
          <div style="margin-top:6px;">${evRows}</div>
        </div>
      `;
    })
    .join("") || `<p class="muted">No multi-stage incidents correlated yet.</p>`;
}

function renderTelemetry(events) {
  $("telemetry-tbody").innerHTML = events
    .map(
      (ev) => `
      <tr>
        <td class="mono">${escapeHtml((ev.ts_iso || "").replace("T", " ").replace("Z", ""))}</td>
        <td class="mono">${escapeHtml(ev.event_type)}</td>
        <td class="mono">${escapeHtml(ev.src_asset_id || ev.src_ip)} -&gt; ${escapeHtml(ev.dst_asset_id || ev.dst_ip)}:${ev.dst_port}</td>
        <td class="mono">${escapeHtml((ev.domain_or_process || "").slice(0, 48))}</td>
        <td class="mono">H=${Number(ev.entropy_score || 0).toFixed(2)} Z=${Number(ev.z_score || 0).toFixed(2)}</td>
        <td><span class="sev sev-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
      </tr>
    `
    )
    .join("");
}

function renderAnalytics(analytics) {
  renderEwmaChart($("ewma-chart-wrap"), analytics.ewma_egress_series || []);
  const tacticCounts = {};
  for (const r of analytics.mitre_rules || []) {
    const tac = r.mitre_tactic || "Discovery";
    tacticCounts[tac] = (tacticCounts[tac] || 0) + Number(r.hit_count || 0);
  }
  renderMitreHeatmap($("mitre-heatmap"), tacticCounts);

  $("dns-entropy-tbody").innerHTML = (analytics.dns_entropy_findings || [])
    .map(
      (d) => `
      <tr>
        <td class="mono">${escapeHtml(d.domain)}</td>
        <td class="mono">${escapeHtml(d.src_asset_id || "-")}</td>
        <td class="mono" style="color:${d.entropy >= 3.55 ? "#fda4af" : "#a7f3d0"}">${d.entropy}</td>
        <td class="mono">${d.label_len}</td>
        <td><span class="sev ${d.is_suspicious ? "sev-CRITICAL" : "sev-INFO"}">${d.tunnel_risk_score}</span></td>
      </tr>
    `
    )
    .join("");

  $("beacon-tbody").innerHTML = (analytics.beacon_candidates || [])
    .map(
      (b) => `
      <tr>
        <td class="mono">${escapeHtml(b.src_asset_id)} -&gt; ${escapeHtml(b.dst_ip)}:${b.dst_port}</td>
        <td class="mono">${b.sample_count}</td>
        <td class="mono">${b.mean_interval_sec}s</td>
        <td class="mono">${b.cv}</td>
        <td><span class="sev ${b.beacon_score >= 60 ? "sev-CRITICAL" : "sev-INFO"}">${b.beacon_score} (${escapeHtml(b.classification)})</span></td>
      </tr>
    `
    )
    .join("");
}

function renderRulesTable(rules) {
  $("rules-tbody").innerHTML = rules
    .map(
      (r) => `
      <tr class="clickable rule-row" data-rule-id="${escapeHtml(r.rule_id)}">
        <td class="mono"><strong>${escapeHtml(r.rule_id)}</strong></td>
        <td>${escapeHtml(r.title)}</td>
        <td class="mono">${escapeHtml(r.rule_type)}</td>
        <td class="mono">${escapeHtml(r.mitre_technique)}</td>
        <td class="mono">${r.hit_count}</td>
        <td><span class="sev sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
      </tr>
    `
    )
    .join("");

  document.querySelectorAll(".rule-row").forEach((row) => {
    row.addEventListener("click", () => {
      const rule = state.rules.find((r) => r.rule_id === row.dataset.ruleId);
      if (!rule) return;
      $("rule-id-input").value = rule.rule_id;
      $("rule-sev-input").value = rule.severity;
      $("rule-title-input").value = rule.title;
      $("rule-type-input").value = rule.rule_type === "SEQUENCE" ? "SINGLE_EVENT" : rule.rule_type;
      $("rule-mitre-input").value = rule.mitre_technique;
      $("rule-dsl-input").value = JSON.stringify(rule.rule_dsl, null, 2);
    });
  });
}

function formatDiffHtml(diffText) {
  return String(diffText || "")
    .split("\n")
    .map((line) => {
      const esc = escapeHtml(line);
      if (line.startsWith("+") && !line.startsWith("+++")) return `<span class="diff-add">${esc}</span>`;
      if (line.startsWith("-") && !line.startsWith("---")) return `<span class="diff-del">${esc}</span>`;
      if (line.startsWith("@@") || line.startsWith("---") || line.startsWith("+++")) return `<span class="diff-hdr">${esc}</span>`;
      return esc;
    })
    .join("\n");
}

function renderPlaybooks(playbooks) {
  $("playbooks-list").innerHTML = playbooks
    .map(
      (pb) => `
      <div class="playbook-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;">
          <div>
            <strong>${escapeHtml(pb.playbook_id)}</strong> • <span class="mono">${escapeHtml(pb.action_type)}</span>
            <span class="pill ${pb.execution_status === "EXECUTED" ? "pill-ok" : pb.execution_status === "ROLLED_BACK" ? "pill-warn" : "pill-info"}">${escapeHtml(pb.execution_status)}</span>
          </div>
          <div style="display:flex;gap:6px;">
            ${pb.execution_status !== "EXECUTED" ? `<button class="btn btn-danger btn-xs exec-pb-btn" data-pb="${escapeHtml(pb.playbook_id)}">Execute Containment</button>` : ""}
            ${pb.execution_status === "EXECUTED" ? `<button class="btn btn-warn btn-xs rollback-pb-btn" data-pb="${escapeHtml(pb.playbook_id)}">Rollback</button>` : ""}
          </div>
        </div>
        <div class="muted" style="font-size:11px;margin-bottom:6px;">Target Asset: ${escapeHtml(pb.target_asset_id)} | Edge: ${escapeHtml(pb.target_edge_id || "Host-Wide")} | Incident: ${escapeHtml(pb.incident_id || "-")}</div>
        <div class="code-box" style="margin-bottom:6px;">${formatDiffHtml(pb.config_diff)}</div>
        <details>
          <summary style="cursor:pointer;color:#7dd3fc;font-size:11.5px;">View Cisco IOS-XE ACL &amp; Linux nftables Payloads</summary>
          <pre class="code-box mt-8">${escapeHtml(pb.generated_cisco_acl)}\n${escapeHtml(pb.generated_nftables)}</pre>
        </details>
      </div>
    `
    )
    .join("") || `<p class="muted">No SOAR playbooks generated yet. Propose one above or from the Attack Graph.</p>`;

  document.querySelectorAll(".exec-pb-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api.executePlaybook(btn.dataset.pb);
        await refreshAll();
      } catch (err) {
        showError(err.message);
      }
    });
  });

  document.querySelectorAll(".rollback-pb-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api.rollbackPlaybook(btn.dataset.pb);
        await refreshAll();
      } catch (err) {
        showError(err.message);
      }
    });
  });
}

function renderLedger(entries, verification) {
  const banner = $("ledger-verify-banner");
  if (verification) {
    banner.style.borderColor = verification.valid ? "rgba(16,185,129,0.55)" : "rgba(244,63,94,0.7)";
    banner.style.color = verification.valid ? "#6ee7b7" : "#fda4af";
    banner.textContent = verification.valid
      ? `SHA-256 CHAIN VERIFIED: ${verification.checked_entries}/${verification.total_entries} entries intact | Head: ${verification.head_hash.slice(0, 24)}...`
      : `TAMPER DETECTED at seq=${verification.first_corrupted_seq} (${(verification.corrupted_entries?.[0]?.reasons || []).join(", ")})`;
  }

  $("ledger-tbody").innerHTML = entries
    .map(
      (e) => `
      <tr>
        <td class="mono">#${e.seq_no}</td>
        <td class="mono">${escapeHtml(e.actor)}</td>
        <td class="mono">${escapeHtml(e.action)}<div class="muted">${escapeHtml(e.entity_type)}:${escapeHtml(e.entity_id)}</div></td>
        <td class="mono">${escapeHtml(e.prev_hash.slice(0, 14))}...</td>
        <td class="mono" style="color:#7dd3fc">${escapeHtml(e.entry_hash.slice(0, 14))}...</td>
      </tr>
    `
    )
    .join("");
}

function renderArtifacts(artifacts) {
  const sel = $("artifact-select");
  const cur = sel.value;
  sel.innerHTML = artifacts.map((a) => `<option value="${escapeHtml(a.filename)}">${escapeHtml(a.filename)}</option>`).join("");
  if (cur && artifacts.some((a) => a.filename === cur)) sel.value = cur;
  const chosen = artifacts.find((a) => a.filename === sel.value) || artifacts[0];
  $("artifact-viewer").textContent = chosen ? chosen.content : "No enterprise artifacts found.";
}

function bindActions() {
  $("graph-source-select").addEventListener("change", async (e) => {
    state.focusSourceId = e.target.value;
    state.graphData = await api.getGraph(state.focusSourceId);
    await updateGraphAndSimulation();
  });

  $("clear-sim-cuts-btn").addEventListener("click", async () => {
    state.simBlockedEdges.clear();
    await updateGraphAndSimulation();
  });

  $("telemetry-type-filter").addEventListener("change", async (e) => {
    const res = await api.getTelemetry(e.target.value, 80);
    renderTelemetry(res.events || []);
  });

  $("recorrelate-btn").addEventListener("click", async () => {
    try {
      await api.runCorrelation();
      await refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  $("test-rule-btn").addEventListener("click", async () => {
    const out = $("rule-test-output");
    try {
      const dsl = JSON.parse($("rule-dsl-input").value);
      const res = await api.testRule({
        rule_id: $("rule-id-input").value.trim(),
        title: $("rule-title-input").value.trim(),
        severity: $("rule-sev-input").value,
        rule_type: $("rule-type-input").value,
        mitre_technique: $("rule-mitre-input").value.trim(),
        rule_dsl: dsl,
      });
      out.textContent =
        `Dry-Run Result: Matched ${res.matched_count} / ${res.total_events_scanned} telemetry events (${res.match_rate_pct ?? 0}%)\n` +
        (res.matched_events || [])
          .slice(0, 6)
          .map((m) => ` - [${m.ts_iso}] ${m.event_type} ${m.src_asset_id || ""} | ${m.domain_or_process || ""}`)
          .join("\n");
    } catch (err) {
      out.textContent = `DSL Compile / Test Error: ${err.message}`;
    }
  });

  $("save-rule-btn").addEventListener("click", async () => {
    try {
      const dsl = JSON.parse($("rule-dsl-input").value);
      const ruleId = $("rule-id-input").value.trim();
      const existingRule = state.rules.find((r) => r.rule_id === ruleId);
      await api.saveRule({
        rule_id: ruleId,
        title: $("rule-title-input").value.trim(),
        severity: $("rule-sev-input").value,
        rule_type: $("rule-type-input").value,
        mitre_tactic: existingRule?.mitre_tactic || "Discovery",
        mitre_technique: $("rule-mitre-input").value.trim(),
        rule_dsl: dsl,
      });
      await api.runCorrelation();
      await refreshAll();
      $("rule-test-output").textContent = "Rule saved, compiled, and re-correlated against live telemetry.";
    } catch (err) {
      showError(err.message);
    }
  });

  document.querySelectorAll(".sim-trigger").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const box = $("sim-status-box");
      box.classList.remove("hidden");
      box.textContent = `Running scenario ${btn.dataset.scenario}...`;
      try {
        const res = await api.runSimulation(btn.dataset.scenario);
        box.textContent = JSON.stringify(res, null, 2);
        await refreshAll();
      } catch (err) {
        box.textContent = `Error: ${err.message}`;
      }
    });
  });

  $("propose-playbook-btn").addEventListener("click", async () => {
    try {
      await api.proposePlaybook({
        incident_id: state.incidents[0]?.incident_id || null,
        action_type: $("soar-action-select").value,
        target_asset_id: $("soar-asset-select").value,
        target_edge_id: $("soar-edge-select").value || null,
      });
      await refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  $("verify-ledger-btn").addEventListener("click", async () => {
    try {
      const ver = await api.verifyLedger();
      const ledgerRes = await api.getLedger();
      renderLedger(ledgerRes.entries || [], ver);
    } catch (err) {
      showError(err.message);
    }
  });

  $("tamper-probe-btn").addEventListener("click", async () => {
    try {
      const proof = await api.runTamperProbe();
      alert(
        `Non-Destructive Tamper Detection Proof:\n` +
        `- Live DB Chain Valid: ${proof.live_chain_valid}\n` +
        `- Cloned & Mutated seq_no: ${proof.simulated_target_seq}\n` +
        `- Tamper Caught by Verifier: ${proof.tamper_detected}\n` +
        `- Detected Reasons: ${(proof.detected_reasons || []).join(", ")}\n` +
        `- Live Head Hash: ${proof.live_head_hash}`
      );
      await refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  $("artifact-select").addEventListener("change", () => renderArtifacts(state.artifacts));
}

// Bootstrap
initAuthUI();
initNavigation();
bindActions();
if (api.isAuthenticated()) {
  enterAuthenticatedShell();
}
