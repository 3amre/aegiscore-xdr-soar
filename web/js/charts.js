/**
 * Custom SVG Time-Series EWMA Anomaly Chart & MITRE ATT&CK Heatmap Matrix.
 * Zero external charting libraries.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, text = null) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  if (text !== null) el.textContent = text;
  return el;
}

function formatBytes(val) {
  if (val >= 1e6) return `${(val / 1e6).toFixed(1)} MB`;
  if (val >= 1e3) return `${(val / 1e3).toFixed(0)} KB`;
  return `${Math.round(val)} B`;
}

export function renderEwmaChart(container, series) {
  container.innerHTML = "";
  if (!series || series.length === 0) {
    container.innerHTML = `<div class="panel-sub">No telemetry volume buckets available yet.</div>`;
    return;
  }

  const W = 620;
  const H = 250;
  const pad = { top: 20, right: 20, bottom: 34, left: 62 };
  const plotW = W - pad.left - pad.right;
  const plotH = H - pad.top - pad.bottom;

  const maxVal = Math.max(
    1024,
    ...series.map((p) => Math.max(p.value || 0, p.upper_band || 0, p.ewma || 0))
  );

  const xPos = (idx) =>
    pad.left + (series.length === 1 ? plotW / 2 : (idx / (series.length - 1)) * plotW);
  const yPos = (val) => pad.top + plotH - (Math.max(0, val) / maxVal) * plotH;

  const svg = svgEl("svg", {
    viewBox: `0 0 ${W} ${H}`,
    style: "width:100%; height:auto; display:block;",
  });

  // Grid lines
  for (let i = 0; i <= 4; i++) {
    const val = (maxVal * i) / 4;
    const y = yPos(val);
    svg.appendChild(
      svgEl("line", {
        x1: pad.left,
        y1: y,
        x2: W - pad.right,
        y2: y,
        stroke: "#1e293b",
        "stroke-dasharray": "3 3",
      })
    );
    svg.appendChild(
      svgEl(
        "text",
        {
          x: pad.left - 8,
          y: y + 4,
          "text-anchor": "end",
          fill: "#64748b",
          "font-size": "10",
          "font-family": "ui-monospace, monospace",
        },
        formatBytes(val)
      )
    );
  }

  // Upper 3-sigma band shaded polygon
  const bandTop = series.map((p, i) => `${xPos(i)},${yPos(p.upper_band)}`).join(" ");
  const bandBottom = [...series]
    .reverse()
    .map((p, idx) => `${xPos(series.length - 1 - idx)},${yPos(p.lower_band)}`)
    .join(" ");
  svg.appendChild(
    svgEl("polygon", {
      points: `${bandTop} ${bandBottom}`,
      fill: "rgba(56, 189, 248, 0.12)",
    })
  );

  // EWMA Baseline polyline
  const ewmaPts = series.map((p, i) => `${xPos(i)},${yPos(p.ewma)}`).join(" ");
  svg.appendChild(
    svgEl("polyline", {
      points: ewmaPts,
      fill: "none",
      stroke: "#38bdf8",
      "stroke-width": "2",
      "stroke-dasharray": "5 3",
    })
  );

  // Observed egress polyline
  const valPts = series.map((p, i) => `${xPos(i)},${yPos(p.value)}`).join(" ");
  svg.appendChild(
    svgEl("polyline", {
      points: valPts,
      fill: "none",
      stroke: "#22c55e",
      "stroke-width": "2.2",
    })
  );

  // Anomaly markers & X labels
  const labelEvery = Math.max(1, Math.ceil(series.length / 6));
  series.forEach((p, i) => {
    const cx = xPos(i);
    const cy = yPos(p.value);
    if (p.is_anomaly) {
      svg.appendChild(
        svgEl("circle", {
          cx,
          cy,
          r: 5.5,
          fill: "#ef4444",
          stroke: "#fecaca",
          "stroke-width": "1.5",
        })
      );
      svg.appendChild(
        svgEl(
          "text",
          {
            x: Math.min(W - 45, cx),
            y: Math.max(14, cy - 10),
            "text-anchor": "middle",
            fill: "#fca5a5",
            "font-size": "10",
            "font-weight": "700",
            "font-family": "ui-monospace, monospace",
          },
          `Z=${p.z_score}`
        )
      );
    }
    if (i % labelEvery === 0 || i === series.length - 1) {
      svg.appendChild(
        svgEl(
          "text",
          {
            x: cx,
            y: H - 10,
            "text-anchor": "middle",
            fill: "#64748b",
            "font-size": "9.5",
            "font-family": "ui-monospace, monospace",
          },
          p.label
        )
      );
    }
  });

  // Legend
  svg.appendChild(
    svgEl("text", { x: pad.left, y: 12, fill: "#22c55e", "font-size": "10", "font-family": "ui-monospace, monospace" }, "— Observed Egress")
  );
  svg.appendChild(
    svgEl("text", { x: pad.left + 130, y: 12, fill: "#38bdf8", "font-size": "10", "font-family": "ui-monospace, monospace" }, "-- EWMA Baseline")
  );
  svg.appendChild(
    svgEl("text", { x: pad.left + 260, y: 12, fill: "#fca5a5", "font-size": "10", "font-family": "ui-monospace, monospace" }, "● Anomaly (Z >= 2.8)")
  );

  container.appendChild(svg);
}

const ORDERED_TACTICS = [
  "Execution",
  "Discovery",
  "Credential Access",
  "Lateral Movement",
  "Command and Control",
  "Exfiltration",
  "Initial Access",
  "Privilege Escalation",
  "Collection",
];

export function renderMitreHeatmap(container, tacticCounts = {}) {
  container.innerHTML = "";
  for (const tactic of ORDERED_TACTICS) {
    const count = Number(tacticCounts[tactic] || 0);
    const cell = document.createElement("div");
    cell.className = `mitre-cell ${count >= 3 ? "hot" : count >= 1 ? "warm" : ""}`;
    cell.innerHTML = `
      <div>
        <div class="item-title">${tactic}</div>
        <div class="item-meta">MITRE ATT&amp;CK</div>
      </div>
      <span class="badge ${count >= 3 ? "badge-CRITICAL" : count >= 1 ? "badge-HIGH" : "badge-INFO"}">${count} hits</span>
    `;
    container.appendChild(cell);
  }
}
