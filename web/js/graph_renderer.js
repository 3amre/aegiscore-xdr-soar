/**
 * Interactive SVG Multi-VLAN Network Topology & Attack-Path Graph Visualizer.
 * Zero external libraries — renders VLAN swimlanes, directed ACL edges,
 * Dijkstra shortest lateral-movement paths, and BFS blast-radius highlights.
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

const STATE_COLORS = {
  CLEAN: { fill: "#0f2744", stroke: "#38bdf8" },
  SUSPICIOUS: { fill: "#382609", stroke: "#f59e0b" },
  COMPROMISED: { fill: "#3f1219", stroke: "#ef4444" },
  CONTAINED: { fill: "#2b1644", stroke: "#a855f7" },
};

export function renderAttackGraph(container, graphData, options = {}) {
  const {
    selectedSourceId = graphData.primary_source_id,
    simulatedBlockedEdges = [],
    onSelectAsset = null,
    onSelectEdge = null,
  } = options;

  container.innerHTML = "";
  const width = 940;
  const height = 580;
  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": "Enterprise Multi-VLAN Attack Graph",
  });

  // Arrowhead markers
  const defs = svgEl("defs");
  const makeMarker = (id, color) => {
    const marker = svgEl("marker", {
      id,
      viewBox: "0 0 10 10",
      refX: "22",
      refY: "5",
      markerWidth: "6",
      markerHeight: "6",
      orient: "auto-start-reverse",
    });
    marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: color }));
    return marker;
  };
  defs.appendChild(makeMarker("arrow-normal", "#475569"));
  defs.appendChild(makeMarker("arrow-attack", "#ef4444"));
  defs.appendChild(makeMarker("arrow-blocked", "#22c55e"));
  svg.appendChild(defs);

  // VLAN Zone Swimlanes
  const zones = [
    { x: 20, y: 20, w: 190, h: 480, title: "VLAN 20 · DMZ / Edge", color: "rgba(56,189,248,0.05)" },
    { x: 220, y: 20, w: 315, h: 440, title: "VLAN 10 · Corp & Bastion", color: "rgba(59,130,246,0.05)" },
    { x: 545, y: 20, w: 195, h: 440, title: "VLAN 30 · Core & Tier-0", color: "rgba(245,158,11,0.05)" },
    { x: 750, y: 20, w: 170, h: 440, title: "VLAN 40 · Crown Jewels", color: "rgba(239,68,68,0.06)" },
    { x: 350, y: 472, w: 250, h: 92, title: "VLAN 50 · SOC Management", color: "rgba(34,197,94,0.05)" },
  ];

  for (const z of zones) {
    svg.appendChild(
      svgEl("rect", {
        x: z.x,
        y: z.y,
        width: z.w,
        height: z.h,
        rx: 10,
        fill: z.color,
        stroke: "#1e293b",
        "stroke-dasharray": "4 4",
      })
    );
    svg.appendChild(
      svgEl(
        "text",
        {
          x: z.x + 10,
          y: z.y + 18,
          fill: "#64748b",
          "font-size": "11",
          "font-weight": "700",
          "font-family": "ui-monospace, monospace",
        },
        z.title
      )
    );
  }

  const assets = graphData.assets || [];
  const edges = graphData.edges || [];
  const assetsById = Object.fromEntries(assets.map((a) => [a.asset_id, a]));
  const blastSet = new Set(graphData.blast_radius?.reachable_asset_ids || []);
  const simBlockedSet = new Set(simulatedBlockedEdges);

  // Collect edges belonging to active Dijkstra paths
  const attackEdgeSet = new Set();
  for (const p of graphData.attack_paths || []) {
    for (const eid of p.edge_ids || []) {
      attackEdgeSet.add(eid);
    }
  }

  // Draw directed firewall edges
  for (const edge of edges) {
    const src = assetsById[edge.src_asset_id];
    const dst = assetsById[edge.dst_asset_id];
    if (!src || !dst) continue;

    const isDenied = edge.action !== "PERMIT" || simBlockedSet.has(edge.edge_id);
    const isAttackEdge = !isDenied && attackEdgeSet.has(edge.edge_id);

    let stroke = "#334155";
    let strokeWidth = 1.6;
    let dash = "";
    let marker = "url(#arrow-normal)";

    if (isDenied) {
      stroke = "#22c55e";
      strokeWidth = 2.2;
      dash = "6 4";
      marker = "url(#arrow-blocked)";
    } else if (isAttackEdge) {
      stroke = "#ef4444";
      strokeWidth = 2.8;
      marker = "url(#arrow-attack)";
    }

    const gEdge = svgEl("g", { class: "graph-edge", style: "cursor:pointer;" });
    const line = svgEl("line", {
      x1: src.pos_x,
      y1: src.pos_y,
      x2: dst.pos_x,
      y2: dst.pos_y,
      stroke,
      "stroke-width": strokeWidth,
      "stroke-dasharray": dash,
      "marker-end": marker,
      opacity: isDenied ? "0.85" : isAttackEdge ? "0.95" : "0.65",
    });
    gEdge.appendChild(line);

    const mx = (src.pos_x + dst.pos_x) / 2;
    const my = (src.pos_y + dst.pos_y) / 2;
    const labelText = isDenied ? `CUT:${edge.port_spec}` : edge.port_spec.split(",").slice(0, 2).join(",");
    const labelBg = svgEl("rect", {
      x: mx - 22,
      y: my - 8,
      width: 44,
      height: 15,
      rx: 4,
      fill: "#090d16",
      stroke: isDenied ? "#22c55e" : isAttackEdge ? "#ef4444" : "#1e293b",
      "stroke-width": "0.8",
    });
    const label = svgEl(
      "text",
      {
        x: mx,
        y: my + 3,
        "text-anchor": "middle",
        fill: isDenied ? "#86efac" : isAttackEdge ? "#fca5a5" : "#94a3b8",
        "font-size": "9",
        "font-family": "ui-monospace, monospace",
      },
      labelText
    );
    gEdge.appendChild(labelBg);
    gEdge.appendChild(label);

    gEdge.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (onSelectEdge) onSelectEdge(edge);
    });
    svg.appendChild(gEdge);
  }

  // Draw asset nodes
  for (const asset of assets) {
    const palette = STATE_COLORS[asset.compromise_state] || STATE_COLORS.CLEAN;
    const isSelected = asset.asset_id === selectedSourceId;
    const inBlast = blastSet.has(asset.asset_id);
    const isCrownJewel = Number(asset.criticality) >= 9 && asset.zone !== "SOC_MGMT";

    const gNode = svgEl("g", {
      transform: `translate(${asset.pos_x}, ${asset.pos_y})`,
      style: "cursor:pointer;",
    });

    if (inBlast || isSelected) {
      gNode.appendChild(
        svgEl("circle", {
          r: isSelected ? 29 : 25,
          fill: "none",
          stroke: isSelected ? "#38bdf8" : "#f59e0b",
          "stroke-width": isSelected ? 2.4 : 1.5,
          "stroke-dasharray": isSelected ? "" : "3 3",
        })
      );
    }

    if (isCrownJewel) {
      gNode.appendChild(
        svgEl("circle", {
          r: 22,
          fill: "none",
          stroke: "#fca5a5",
          "stroke-width": 1.2,
          opacity: "0.7",
        })
      );
    }

    gNode.appendChild(
      svgEl("circle", {
        r: 18,
        fill: palette.fill,
        stroke: palette.stroke,
        "stroke-width": 2.4,
      })
    );

    // Criticality badge inside node
    gNode.appendChild(
      svgEl(
        "text",
        {
          y: 4,
          "text-anchor": "middle",
          fill: "#f8fafc",
          "font-size": "10",
          "font-weight": "700",
          "font-family": "ui-monospace, monospace",
        },
        `C${asset.criticality}`
      )
    );

    // Hostname + IP below node
    gNode.appendChild(
      svgEl(
        "text",
        {
          y: 33,
          "text-anchor": "middle",
          fill: "#e2e8f0",
          "font-size": "10.5",
          "font-weight": "700",
          "font-family": "ui-monospace, monospace",
        },
        asset.hostname
      )
    );
    gNode.appendChild(
      svgEl(
        "text",
        {
          y: 45,
          "text-anchor": "middle",
          fill: "#94a3b8",
          "font-size": "9.5",
          "font-family": "ui-monospace, monospace",
        },
        `${asset.ip_address} (V${asset.vlan_id})`
      )
    );

    gNode.addEventListener("click", () => {
      if (onSelectAsset) onSelectAsset(asset);
    });
    svg.appendChild(gNode);
  }

  container.appendChild(svg);
}
