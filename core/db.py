"""Thread-safe SQLite database manager, schema definition, and enterprise seeder."""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .audit_ledger import append_ledger_entry

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL UNIQUE,
    ip_address TEXT NOT NULL,
    vlan_id INTEGER NOT NULL,
    vrf_name TEXT NOT NULL,
    zone TEXT NOT NULL,
    os_platform TEXT NOT NULL,
    criticality INTEGER NOT NULL CHECK(criticality BETWEEN 1 AND 10),
    compromise_state TEXT NOT NULL DEFAULT 'CLEAN',
    risk_score REAL NOT NULL DEFAULT 0.0,
    pos_x REAL NOT NULL,
    pos_y REAL NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS firewall_edges (
    edge_id TEXT PRIMARY KEY,
    src_asset_id TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    dst_asset_id TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    port_spec TEXT NOT NULL,
    acl_name TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'PERMIT',
    exposure_weight REAL NOT NULL,
    is_critical_choke INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_events (
    event_id TEXT PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    ts_iso TEXT NOT NULL,
    event_type TEXT NOT NULL,
    src_asset_id TEXT REFERENCES assets(asset_id),
    dst_asset_id TEXT REFERENCES assets(asset_id),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    domain_or_process TEXT,
    username TEXT,
    entropy_score REAL NOT NULL DEFAULT 0.0,
    z_score REAL NOT NULL DEFAULT 0.0,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    severity TEXT NOT NULL DEFAULT 'INFO',
    raw_payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_events(ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_src ON telemetry_events(src_asset_id, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_type ON telemetry_events(event_type, ts_epoch DESC);

CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    severity TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    rule_dsl_json TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    false_positive_notes TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlated_incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    severity TEXT NOT NULL,
    kill_chain_stage TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    primary_asset_id TEXT REFERENCES assets(asset_id),
    target_asset_id TEXT REFERENCES assets(asset_id),
    mitre_techniques_json TEXT NOT NULL,
    evidence_event_ids_json TEXT NOT NULL,
    recommended_cut_edges_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS soar_playbooks (
    playbook_id TEXT PRIMARY KEY,
    incident_id TEXT REFERENCES correlated_incidents(incident_id),
    action_type TEXT NOT NULL,
    target_asset_id TEXT REFERENCES assets(asset_id),
    target_edge_id TEXT REFERENCES firewall_edges(edge_id),
    generated_cisco_acl TEXT NOT NULL,
    generated_nftables TEXT NOT NULL,
    config_diff TEXT NOT NULL,
    execution_status TEXT NOT NULL DEFAULT 'PROPOSED',
    executed_by TEXT,
    executed_at TEXT
);

CREATE TABLE IF NOT EXISTS forensic_audit_chain (
    seq_no INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id TEXT NOT NULL UNIQUE,
    ts_iso TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


class DatabaseManager:
    """Thread-safe SQLite manager using WAL mode and thread-local connections."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._all_conns: List[sqlite3.Connection] = []
        self._init_schema()

    def _get_conn(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            self._local.conn = conn
            with self._write_lock:
                self._all_conns.append(conn)
        return conn

    def _init_schema(self) -> None:
        with self._write_lock:
            conn = self._get_conn()
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialize write transactions across all server and simulator threads."""
        with self._write_lock:
            conn = self._get_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def fetchall(self, query: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        conn = self._get_conn()
        cur = conn.execute(query, params)
        return [dict(row) for row in cur.fetchall()]

    def fetchone(self, query: str, params: Sequence[Any] = ()) -> Optional[Dict[str, Any]]:
        conn = self._get_conn()
        cur = conn.execute(query, params)
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def execute(self, query: str, params: Sequence[Any] = ()) -> int:
        with self.transaction() as conn:
            cur = conn.execute(query, params)
            return cur.rowcount

    def close_all(self) -> None:
        with self._write_lock:
            for conn in self._all_conns:
                try:
                    conn.close()
                except Exception:
                    pass
            self._all_conns.clear()
            if hasattr(self._local, "conn"):
                delattr(self._local, "conn")


def build_enterprise_assets(now_iso: str) -> List[Tuple[Any, ...]]:
    """Define a segmented multi-VLAN, multi-VRF enterprise topology."""
    raw_assets = [
        # VLAN 20 - DMZ / Edge (Left column)
        ("AST-EXT-GW", "WAN-EGRESS-GW", "198.51.100.1", 20, "VRF-DMZ", "EXTERNAL_GATEWAY", "Cisco IOS-XE 17.9", 2, "CLEAN", 15.0, 95.0, 110.0),
        ("AST-VPN-01", "EDGE-VPN-01", "10.20.20.2", 20, "VRF-DMZ", "DMZ_EDGE", "Cisco IOS-XE 17.9", 8, "CLEAN", 22.0, 110.0, 290.0),
        ("AST-WEB-01", "DMZ-API-GW01", "10.20.20.10", 20, "VRF-DMZ", "DMZ_EDGE", "RHEL 9", 6, "CLEAN", 28.0, 240.0, 440.0),
        # VLAN 10 - Corporate Workstations (Upper-left / center-left)
        ("AST-WS-014", "FIN-WKS-014", "10.10.10.14", 10, "VRF-CORP", "USER_WORKSTATION", "Windows 11 Enterprise", 4, "CLEAN", 12.0, 290.0, 120.0),
        ("AST-WS-022", "DEV-WKS-022", "10.10.10.22", 10, "VRF-CORP", "USER_WORKSTATION", "Windows 11 Enterprise", 5, "CLEAN", 14.0, 310.0, 275.0),
        ("AST-JUMP-01", "ADM-JUMP-01", "10.10.10.50", 10, "VRF-CORP", "ADMIN_BASTION", "RHEL 9", 8, "CLEAN", 20.0, 475.0, 200.0),
        # VLAN 30 - Identity & Core Services (Center-right)
        ("AST-DC-001", "CORP-DC-001", "10.30.30.10", 30, "VRF-CORE", "IDENTITY_TIER0", "Windows Server 2022", 10, "CLEAN", 25.0, 640.0, 145.0),
        ("AST-IAM-01", "CORP-PKI-01", "10.30.30.15", 30, "VRF-CORE", "IDENTITY_TIER0", "Windows Server 2022", 9, "CLEAN", 18.0, 640.0, 310.0),
        ("AST-APP-01", "ERP-APP-01", "10.30.30.25", 30, "VRF-CORE", "CORE_APP", "RHEL 9", 8, "CLEAN", 19.0, 500.0, 420.0),
        # VLAN 40 - Crown Jewel Data Tier (Far right)
        ("AST-DB-001", "CROWN-SQL-01", "10.40.40.10", 40, "VRF-DATA", "CROWN_JEWEL_DB", "RHEL 9 / PostgreSQL", 10, "CLEAN", 24.0, 840.0, 230.0),
        ("AST-BAK-01", "VAULT-BAK-01", "10.40.40.20", 40, "VRF-DATA", "CROWN_JEWEL_DB", "RHEL 9 / Immutable", 9, "CLEAN", 16.0, 840.0, 410.0),
        # VLAN 50 - SOC Management (Bottom-center)
        ("AST-SOC-01", "AEGIS-SIEM-01", "10.50.50.10", 50, "VRF-MGMT", "SOC_MGMT", "RHEL 9", 9, "CLEAN", 8.0, 475.0, 520.0),
    ]
    for item in raw_assets:
        ipaddress.ip_address(item[2])
    return [(*item, now_iso) for item in raw_assets]


def build_firewall_edges(now_iso: str) -> List[Tuple[Any, ...]]:
    """Define directed L3/L4 firewall reachability edges with Cisco ACL bindings."""
    edges = [
        # Workstation egress & AD auth
        ("EDGE-001", "AST-WS-014", "AST-EXT-GW", "TCP/UDP", "53,443", "ACL-VLAN10-EGRESS", "PERMIT", 1.8, 0),
        ("EDGE-002", "AST-WS-014", "AST-DC-001", "TCP/UDP", "53,88,389,445", "ACL-VLAN10-TO-VLAN30", "PERMIT", 2.1, 1),
        ("EDGE-003", "AST-WS-014", "AST-JUMP-01", "TCP", "22,3389", "ACL-VLAN10-ADMIN", "PERMIT", 2.4, 1),
        ("EDGE-004", "AST-WS-022", "AST-EXT-GW", "TCP/UDP", "53,443", "ACL-VLAN10-EGRESS", "PERMIT", 1.8, 0),
        ("EDGE-005", "AST-WS-022", "AST-APP-01", "TCP", "8080,8443", "ACL-DEV-TO-ERP", "PERMIT", 2.8, 0),
        ("EDGE-006", "AST-WS-022", "AST-JUMP-01", "TCP", "22,5985", "ACL-VLAN10-ADMIN", "PERMIT", 2.2, 1),
        # DMZ to Core
        ("EDGE-007", "AST-VPN-01", "AST-JUMP-01", "TCP", "22,3389", "ACL-DMZ-TO-BASTION", "PERMIT", 2.5, 1),
        ("EDGE-008", "AST-WEB-01", "AST-APP-01", "TCP", "8443,9000", "ACL-DMZ-TO-ERP", "PERMIT", 2.0, 1),
        # Bastion & Core lateral reachability
        ("EDGE-009", "AST-JUMP-01", "AST-DC-001", "TCP", "445,3389,5985", "ACL-BASTION-TO-TIER0", "PERMIT", 1.6, 1),
        ("EDGE-010", "AST-JUMP-01", "AST-IAM-01", "TCP", "22,443,5985", "ACL-BASTION-TO-PKI", "PERMIT", 1.9, 0),
        ("EDGE-011", "AST-JUMP-01", "AST-DB-001", "TCP", "22,5432", "ACL-BASTION-TO-DATA", "PERMIT", 2.0, 1),
        # Core to Crown Jewels & Egress
        ("EDGE-012", "AST-DC-001", "AST-IAM-01", "TCP", "88,135,445,636", "ACL-CORE-IDENTITY", "PERMIT", 1.5, 0),
        ("EDGE-013", "AST-DC-001", "AST-DB-001", "TCP", "445,5985,5432", "ACL-VLAN30-TO-VLAN40", "PERMIT", 1.7, 1),
        ("EDGE-014", "AST-APP-01", "AST-DB-001", "TCP", "5432", "ACL-ERP-TO-POSTGRES", "PERMIT", 1.9, 1),
        ("EDGE-015", "AST-DB-001", "AST-BAK-01", "TCP", "22,873,9090", "ACL-VLAN40-BACKUP", "PERMIT", 2.2, 0),
        ("EDGE-016", "AST-DB-001", "AST-EXT-GW", "TCP/UDP", "53,443", "ACL-VLAN40-EGRESS-LEGACY", "PERMIT", 2.6, 1),
        ("EDGE-017", "AST-DC-001", "AST-EXT-GW", "TCP/UDP", "53,443", "ACL-VLAN30-DNS-EGRESS", "PERMIT", 2.4, 1),
        # Telemetry feeds to SOC
        ("EDGE-018", "AST-APP-01", "AST-SOC-01", "TCP", "514,6514", "ACL-SYSLOG-TO-SOC", "PERMIT", 3.5, 0),
        ("EDGE-019", "AST-DB-001", "AST-SOC-01", "TCP", "514,6514", "ACL-SYSLOG-TO-SOC", "PERMIT", 3.5, 0),
    ]
    return [(*edge, now_iso) for edge in edges]


def seed_database_if_empty(db: DatabaseManager, rules_catalog: List[Dict[str, Any]]) -> bool:
    """Idempotently seed enterprise topology, ACL graph, and detection rules."""
    existing = db.fetchone("SELECT COUNT(*) AS cnt FROM assets")
    now_iso = _utc_iso()
    seeded = False

    if existing and int(existing["cnt"]) == 0:
        assets = build_enterprise_assets(now_iso)
        edges = build_firewall_edges(now_iso)
        with db.transaction() as conn:
            conn.executemany(
                """
                INSERT INTO assets (
                    asset_id, hostname, ip_address, vlan_id, vrf_name, zone,
                    os_platform, criticality, compromise_state, risk_score,
                    pos_x, pos_y, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                assets,
            )
            conn.executemany(
                """
                INSERT INTO firewall_edges (
                    edge_id, src_asset_id, dst_asset_id, protocol, port_spec,
                    acl_name, action, exposure_weight, is_critical_choke, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                edges,
            )
        append_ledger_entry(
            db,
            actor="SYSTEM_BOOTSTRAP",
            action="TOPOLOGY_SEEDED",
            entity_type="NETWORK_GRAPH",
            entity_id="ENTERPRISE_MULTI_VLAN",
            payload={"asset_count": len(assets), "edge_count": len(edges)},
        )
        seeded = True

    rule_cnt = db.fetchone("SELECT COUNT(*) AS cnt FROM detection_rules")
    if rule_cnt and int(rule_cnt["cnt"]) == 0 and rules_catalog:
        with db.transaction() as conn:
            for rule in rules_catalog:
                conn.execute(
                    """
                    INSERT INTO detection_rules (
                        rule_id, title, description, enabled, severity,
                        mitre_tactic, mitre_technique, rule_type, rule_dsl_json,
                        hit_count, false_positive_notes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        rule["rule_id"],
                        rule["title"],
                        rule["description"],
                        1 if rule.get("enabled", True) else 0,
                        rule["severity"],
                        rule["mitre_tactic"],
                        rule["mitre_technique"],
                        rule["rule_type"],
                        json.dumps(rule["dsl"], sort_keys=True),
                        rule.get("false_positive_notes", ""),
                        now_iso,
                    ),
                )
        append_ledger_entry(
            db,
            actor="SYSTEM_BOOTSTRAP",
            action="DETECTION_RULES_LOADED",
            entity_type="RULE_CATALOG",
            entity_id="SIGMA_DSL_V1",
            payload={"rule_count": len(rules_catalog)},
        )

    return seeded
