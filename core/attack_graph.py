"""Weighted directed attack-graph engine for lateral-movement & mitigation analysis.

Implements:
- Risk-weighted Dijkstra shortest-path search from entry/compromised assets to Crown Jewels.
- BFS blast-radius reachability and exposed criticality mass calculation.
- Edmonds-Karp max-flow / min-cut + empirical risk-reduction ranking for ACL mitigations.
- What-if edge blocking simulator for pre-deployment SOC impact preview.
"""

from __future__ import annotations

import heapq
from collections import defaultdict, deque
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Set, Tuple

if TYPE_CHECKING:
    from .db import DatabaseManager

_HIGH_RISK_PORTS = {"445", "5985", "5986", "3389", "22", "88", "135", "5432"}


def _protocol_risk_factor(port_spec: str) -> float:
    """Return lower traversal cost (higher risk) when lateral-movement ports are open."""
    ports = {p.strip() for p in str(port_spec).split(",") if p.strip()}
    if ports & {"445", "5985", "3389"}:
        return 0.72
    if ports & _HIGH_RISK_PORTS:
        return 0.85
    return 1.05


def _edge_traversal_cost(edge: Dict[str, Any], dst_asset: Dict[str, Any]) -> float:
    """Compute risk-weighted traversal cost w(u, v) for Dijkstra pathfinding."""
    base_weight = float(edge.get("exposure_weight", 2.0))
    criticality = int(dst_asset.get("criticality", 5))
    # Higher-value targets attract lower attacker friction adjustment, bounded >= 0.45
    target_factor = max(0.45, 1.0 - 0.05 * criticality)
    proto_factor = _protocol_risk_factor(str(edge.get("port_spec", "")))
    return round(base_weight * target_factor * proto_factor, 4)


def _business_disruption_cost(edge: Dict[str, Any], src: Dict[str, Any], dst: Dict[str, Any]) -> float:
    """Estimate operational disruption cost of blocking an edge via ACL."""
    acl_name = str(edge.get("acl_name", "")).upper()
    if "SYSLOG" in acl_name or dst.get("zone") == "SOC_MGMT":
        return 4.5  # Blocking SIEM telemetry blinds SOC visibility
    if src.get("zone") == "CORE_APP" and dst.get("zone") == "CROWN_JEWEL_DB":
        return 3.2  # Blocking production ERP -> DB breaks core business app
    if src.get("zone") == "USER_WORKSTATION" and dst.get("zone") == "IDENTITY_TIER0":
        return 1.6  # Blocking workstation SMB/WinRM while preserving Kerberos/DNS is moderate
    if "EGRESS" in acl_name and src.get("zone") == "CROWN_JEWEL_DB":
        return 0.8  # Crown jewel DBs should never initiate internet egress
    if int(edge.get("is_critical_choke", 0)) == 1:
        return 1.15
    return 1.5


def _load_graph_state(
    db: "DatabaseManager",
    excluded_edge_ids: Optional[Iterable[str]] = None,
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    """Load assets and active PERMIT edges, optionally excluding simulated-blocked edges."""
    excluded = set(excluded_edge_ids or ())
    asset_rows = db.fetchall("SELECT * FROM assets ORDER BY criticality DESC, asset_id ASC")
    assets_by_id = {row["asset_id"]: row for row in asset_rows}

    edge_rows = db.fetchall("SELECT * FROM firewall_edges ORDER BY edge_id ASC")
    active_edges: List[Dict[str, Any]] = []
    adj: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for edge in edge_rows:
        if edge["action"] == "PERMIT" and edge["edge_id"] not in excluded:
            if edge["src_asset_id"] in assets_by_id and edge["dst_asset_id"] in assets_by_id:
                active_edges.append(edge)
                adj[edge["src_asset_id"]].append(edge)

    return assets_by_id, active_edges, adj


def _default_source_assets(assets_by_id: Dict[str, Dict[str, Any]]) -> List[str]:
    """Select compromised/suspicious nodes, falling back to perimeter/workstation entry nodes."""
    compromised = [
        aid
        for aid, a in assets_by_id.items()
        if a.get("compromise_state") in ("COMPROMISED", "SUSPICIOUS")
    ]
    if compromised:
        return compromised
    fallback = [
        aid
        for aid, a in assets_by_id.items()
        if a.get("zone") in ("USER_WORKSTATION", "DMZ_EDGE")
    ]
    return fallback[:2] if fallback else list(assets_by_id.keys())[:1]


def find_lateral_movement_paths(
    db: "DatabaseManager",
    source_ids: Optional[List[str]] = None,
    target_min_criticality: int = 9,
    excluded_edge_ids: Optional[Iterable[str]] = None,
    max_paths: int = 8,
) -> List[Dict[str, Any]]:
    """Run risk-weighted Dijkstra from source assets to high-value Crown Jewels."""
    assets_by_id, _, adj = _load_graph_state(db, excluded_edge_ids=excluded_edge_ids)
    sources = source_ids or _default_source_assets(assets_by_id)
    targets = {
        aid
        for aid, asset in assets_by_id.items()
        if int(asset.get("criticality", 0)) >= target_min_criticality
        and asset.get("zone") != "SOC_MGMT"
    }

    discovered_paths: List[Dict[str, Any]] = []

    for src_id in sources:
        if src_id not in assets_by_id:
            continue
        # Dijkstra state: (cumulative_cost, current_node, node_path, edge_path)
        heap: List[Tuple[float, str, List[str], List[Dict[str, Any]]]] = [
            (0.0, src_id, [src_id], [])
        ]
        best_cost: Dict[str, float] = {src_id: 0.0}

        while heap:
            cost, node, node_path, edge_path = heapq.heappop(heap)
            if cost > best_cost.get(node, float("inf")):
                continue

            if node in targets and node != src_id:
                risk_score = round(min(99.5, 100.0 / (1.0 + 0.22 * cost)), 2)
                discovered_paths.append(
                    {
                        "source_asset_id": src_id,
                        "source_hostname": assets_by_id[src_id]["hostname"],
                        "target_asset_id": node,
                        "target_hostname": assets_by_id[node]["hostname"],
                        "target_criticality": assets_by_id[node]["criticality"],
                        "hop_count": len(edge_path),
                        "total_cost": round(cost, 3),
                        "path_risk_score": risk_score,
                        "node_path": node_path,
                        "node_hostnames": [assets_by_id[n]["hostname"] for n in node_path],
                        "edge_ids": [e["edge_id"] for e in edge_path],
                        "acl_chain": [e["acl_name"] for e in edge_path],
                        "ports_used": [e["port_spec"] for e in edge_path],
                    }
                )

            for edge in adj.get(node, []):
                nxt = edge["dst_asset_id"]
                if nxt in node_path:
                    continue
                step_cost = _edge_traversal_cost(edge, assets_by_id[nxt])
                nxt_cost = cost + step_cost
                if nxt_cost < best_cost.get(nxt, float("inf")):
                    best_cost[nxt] = nxt_cost
                    heapq.heappush(
                        heap,
                        (nxt_cost, nxt, node_path + [nxt], edge_path + [edge]),
                    )

    discovered_paths.sort(key=lambda p: (-p["path_risk_score"], p["hop_count"], p["total_cost"]))
    return discovered_paths[:max_paths]


def compute_blast_radius(
    db: "DatabaseManager",
    source_asset_id: str,
    excluded_edge_ids: Optional[Iterable[str]] = None,
    max_depth: int = 5,
) -> Dict[str, Any]:
    """Compute BFS lateral blast radius and exposed criticality mass from `source_asset_id`."""
    assets_by_id, _, adj = _load_graph_state(db, excluded_edge_ids=excluded_edge_ids)
    if source_asset_id not in assets_by_id:
        return {
            "source_asset_id": source_asset_id,
            "reachable_asset_ids": [],
            "reachable_count": 0,
            "reachable_vlans": [],
            "exposed_crown_jewels": [],
            "blast_radius_pct": 0.0,
        }

    visited: Dict[str, int] = {source_asset_id: 0}
    queue: deque[Tuple[str, int]] = deque([(source_asset_id, 0)])
    traversed_edges: Set[str] = set()

    while queue:
        current, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for edge in adj.get(current, []):
            nxt = edge["dst_asset_id"]
            traversed_edges.add(edge["edge_id"])
            if nxt not in visited:
                visited[nxt] = depth + 1
                queue.append((nxt, depth + 1))

    reachable_ids = [aid for aid in visited if aid != source_asset_id]
    total_mass = sum(int(a["criticality"]) for a in assets_by_id.values()) or 1
    exposed_mass = sum(int(assets_by_id[aid]["criticality"]) for aid in reachable_ids)
    reachable_vlans = sorted({int(assets_by_id[aid]["vlan_id"]) for aid in reachable_ids})
    crown_jewels = [
        {
            "asset_id": aid,
            "hostname": assets_by_id[aid]["hostname"],
            "vlan_id": assets_by_id[aid]["vlan_id"],
            "criticality": assets_by_id[aid]["criticality"],
            "hops": visited[aid],
        }
        for aid in reachable_ids
        if int(assets_by_id[aid]["criticality"]) >= 9 and assets_by_id[aid]["zone"] != "SOC_MGMT"
    ]

    return {
        "source_asset_id": source_asset_id,
        "source_hostname": assets_by_id[source_asset_id]["hostname"],
        "reachable_asset_ids": reachable_ids,
        "reachable_count": len(reachable_ids),
        "reachable_vlans": reachable_vlans,
        "exposed_crown_jewels": crown_jewels,
        "exposed_crown_jewel_count": len(crown_jewels),
        "traversed_edge_ids": sorted(traversed_edges),
        "blast_radius_pct": round((exposed_mass / total_mass) * 100.0, 2),
        "hop_distances": visited,
    }


def _edmonds_karp_min_cut(
    sources: List[str],
    targets: Set[str],
    active_edges: List[Dict[str, Any]],
) -> Set[str]:
    """Compute an S-T minimum cut edge set using Edmonds-Karp max-flow."""
    if not sources or not targets:
        return set()

    super_s = "__SUPER_SRC__"
    super_t = "__SUPER_DST__"

    capacity: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
    edge_lookup: Dict[Tuple[str, str], str] = {}

    INF = 1e6
    for s in sources:
        if s not in targets:
            capacity[super_s][s] = INF
    for t in targets:
        capacity[t][super_t] = INF

    for edge in active_edges:
        u = edge["src_asset_id"]
        v = edge["dst_asset_id"]
        # Assign inverse-weight capacity so critical choke/high-exposure edges are preferred cuts
        cap = round(10.0 / max(0.5, float(edge.get("exposure_weight", 2.0))), 3)
        capacity[u][v] += cap
        edge_lookup[(u, v)] = edge["edge_id"]

    flow: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))

    def bfs_augment() -> Optional[Dict[str, str]]:
        parent: Dict[str, str] = {super_s: ""}
        q: deque[str] = deque([super_s])
        while q:
            u = q.popleft()
            if u == super_t:
                return parent
            for v, cap_uv in capacity[u].items():
                if v not in parent and cap_uv - flow[u][v] > 1e-9:
                    parent[v] = u
                    q.append(v)
        return None

    while True:
        parent = bfs_augment()
        if parent is None:
            break
        # Find bottleneck residual capacity along path
        bottleneck = INF
        v = super_t
        while v != super_s:
            u = parent[v]
            bottleneck = min(bottleneck, capacity[u][v] - flow[u][v])
            v = u
        v = super_t
        while v != super_s:
            u = parent[v]
            flow[u][v] += bottleneck
            flow[v][u] -= bottleneck
            v = u

    # Find vertices reachable from super_s in residual graph
    reachable: Set[str] = {super_s}
    q: deque[str] = deque([super_s])
    while q:
        u = q.popleft()
        for v, cap_uv in capacity[u].items():
            if v not in reachable and cap_uv - flow[u][v] > 1e-9:
                reachable.add(v)
                q.append(v)

    min_cut_edges: Set[str] = set()
    for (u, v), eid in edge_lookup.items():
        if u in reachable and v not in reachable:
            min_cut_edges.add(eid)
    return min_cut_edges


def rank_mitigation_cuts(
    db: "DatabaseManager",
    source_ids: Optional[List[str]] = None,
    target_min_criticality: int = 9,
) -> List[Dict[str, Any]]:
    """Rank ACL edges by min-cut membership, path centrality, and risk reduction per disruption."""
    assets_by_id, active_edges, _ = _load_graph_state(db)
    sources = source_ids or _default_source_assets(assets_by_id)
    targets = {
        aid
        for aid, asset in assets_by_id.items()
        if int(asset.get("criticality", 0)) >= target_min_criticality
        and asset.get("zone") != "SOC_MGMT"
    }

    baseline_paths = find_lateral_movement_paths(
        db,
        source_ids=sources,
        target_min_criticality=target_min_criticality,
        max_paths=20,
    )
    if not baseline_paths:
        return []

    min_cut_ids = _edmonds_karp_min_cut(sources, targets, active_edges)

    edge_freq: Dict[str, int] = defaultdict(int)
    for path in baseline_paths:
        for eid in path["edge_ids"]:
            edge_freq[eid] += 1

    primary_src = sources[0]
    baseline_blast = compute_blast_radius(db, primary_src)
    baseline_paths_count = len(baseline_paths)
    baseline_cj_count = baseline_blast["exposed_crown_jewel_count"]

    candidates_by_id = {e["edge_id"]: e for e in active_edges}
    ranked: List[Dict[str, Any]] = []

    for eid in sorted(set(edge_freq.keys()) | min_cut_ids):
        edge = candidates_by_id.get(eid)
        if not edge:
            continue
        src_asset = assets_by_id[edge["src_asset_id"]]
        dst_asset = assets_by_id[edge["dst_asset_id"]]

        after_paths = find_lateral_movement_paths(
            db,
            source_ids=sources,
            target_min_criticality=target_min_criticality,
            excluded_edge_ids=[eid],
            max_paths=20,
        )
        after_blast = compute_blast_radius(db, primary_src, excluded_edge_ids=[eid])

        paths_eliminated = max(0, baseline_paths_count - len(after_paths))
        cj_reduction = max(0, baseline_cj_count - after_blast["exposed_crown_jewel_count"])
        blast_drop_pct = round(
            max(0.0, baseline_blast["blast_radius_pct"] - after_blast["blast_radius_pct"]), 2
        )

        disruption = _business_disruption_cost(edge, src_asset, dst_asset)
        in_min_cut = eid in min_cut_ids
        raw_impact = (
            cj_reduction * 45.0
            + paths_eliminated * 22.0
            + blast_drop_pct * 1.4
            + edge_freq.get(eid, 0) * 10.0
            + (25.0 if in_min_cut else 0.0)
        )
        mitigation_score = round(raw_impact / disruption, 2)

        ranked.append(
            {
                "edge_id": eid,
                "acl_name": edge["acl_name"],
                "src_asset_id": edge["src_asset_id"],
                "src_hostname": src_asset["hostname"],
                "src_ip": src_asset["ip_address"],
                "dst_asset_id": edge["dst_asset_id"],
                "dst_hostname": dst_asset["hostname"],
                "dst_ip": dst_asset["ip_address"],
                "protocol": edge["protocol"],
                "port_spec": edge["port_spec"],
                "in_min_cut": in_min_cut,
                "attack_path_hits": edge_freq.get(eid, 0),
                "paths_eliminated": paths_eliminated,
                "crown_jewel_reduction": cj_reduction,
                "blast_radius_drop_pct": blast_drop_pct,
                "disruption_cost": disruption,
                "mitigation_score": mitigation_score,
            }
        )

    ranked.sort(key=lambda r: r["mitigation_score"], reverse=True)
    return ranked[:8]


def simulate_edge_cut(
    db: "DatabaseManager",
    edge_ids_to_block: List[str],
    source_asset_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Compare attack-graph exposure before and after simulating blocking `edge_ids_to_block`."""
    assets_by_id, _, _ = _load_graph_state(db)
    sources = [source_asset_id] if source_asset_id and source_asset_id in assets_by_id else _default_source_assets(assets_by_id)
    primary_src = sources[0]

    before_blast = compute_blast_radius(db, primary_src)
    after_blast = compute_blast_radius(db, primary_src, excluded_edge_ids=edge_ids_to_block)

    before_paths = find_lateral_movement_paths(db, source_ids=sources, max_paths=15)
    after_paths = find_lateral_movement_paths(
        db, source_ids=sources, excluded_edge_ids=edge_ids_to_block, max_paths=15
    )

    return {
        "simulated_blocked_edges": edge_ids_to_block,
        "source_asset_id": primary_src,
        "source_hostname": assets_by_id[primary_src]["hostname"] if primary_src in assets_by_id else primary_src,
        "before": {
            "blast_radius_pct": before_blast["blast_radius_pct"],
            "reachable_count": before_blast["reachable_count"],
            "exposed_crown_jewels": before_blast["exposed_crown_jewel_count"],
            "attack_path_count": len(before_paths),
            "top_paths": before_paths[:5],
        },
        "after": {
            "blast_radius_pct": after_blast["blast_radius_pct"],
            "reachable_count": after_blast["reachable_count"],
            "exposed_crown_jewels": after_blast["exposed_crown_jewel_count"],
            "attack_path_count": len(after_paths),
            "top_paths": after_paths[:5],
        },
        "delta": {
            "blast_radius_drop_pct": round(
                before_blast["blast_radius_pct"] - after_blast["blast_radius_pct"], 2
            ),
            "paths_eliminated": max(0, len(before_paths) - len(after_paths)),
            "crown_jewels_protected": max(
                0,
                before_blast["exposed_crown_jewel_count"] - after_blast["exposed_crown_jewel_count"],
            ),
        },
    }
