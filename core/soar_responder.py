"""Automated SOAR containment generator and executor.

Generates production-ready:
- Cisco IOS-XE Extended ACLs & Quarantine VLAN 99 port reassignment stanzas
- Linux nftables + ufw containment rulesets
- Unified configuration drift diffs via `difflib.unified_diff`
"""

from __future__ import annotations

import difflib
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from uuid import uuid4

from .audit_ledger import append_ledger_entry

if TYPE_CHECKING:
    from .db import DatabaseManager


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def _parse_ports(port_spec: str) -> List[str]:
    return [p.strip() for p in str(port_spec).split(",") if p.strip().isdigit()]


def _generate_cisco_stanza(
    action_type: str,
    edge: Optional[Dict[str, Any]],
    src_asset: Optional[Dict[str, Any]],
    dst_asset: Optional[Dict[str, Any]],
    playbook_id: str,
) -> Tuple[str, str]:
    """Generate (baseline_cfg, proposed_cfg) Cisco IOS-XE configuration blocks."""
    if action_type == "QUARANTINE_VLAN99" and src_asset:
        hostname = src_asset["hostname"]
        ip_addr = src_asset["ip_address"]
        old_vlan = src_asset["vlan_id"]
        baseline = (
            f"! Baseline Access Switch Port Policy for {hostname} ({ip_addr})\n"
            f"interface GigabitEthernet1/0/14\n"
            f" description ENDPOINT-{hostname}\n"
            f" switchport mode access\n"
            f" switchport access vlan {old_vlan}\n"
            f" spanning-tree portfast\n"
            f"!\n"
        )
        proposed = (
            f"! SOAR Containment [{playbook_id}] - Quarantine {hostname} ({ip_addr})\n"
            f"interface GigabitEthernet1/0/14\n"
            f" description QUARANTINED-BY-AEGISCORE-{playbook_id}\n"
            f" switchport mode access\n"
            f" switchport access vlan 99\n"
            f" ip access-group ACL-QUARANTINE-VLAN99 in\n"
            f" spanning-tree portfast\n"
            f"!\n"
            f"ip access-list extended ACL-QUARANTINE-VLAN99\n"
            f" remark Allow only SOC forensics & DHCP renewal\n"
            f" permit tcp host {ip_addr} host 10.50.50.10 eq 6514\n"
            f" deny ip host {ip_addr} any log-input\n"
        )
        return baseline, proposed

    # Default: Edge ACL Block
    if not edge or not src_asset or not dst_asset:
        return (
            "! Baseline ACL\nip access-list extended ACL-ENTERPRISE-DEFAULT\n permit ip any any\n",
            f"! SOAR Containment [{playbook_id}]\nip access-list extended ACL-ENTERPRISE-DEFAULT\n deny ip any any log-input\n",
        )

    acl_name = edge["acl_name"]
    src_ip = src_asset["ip_address"]
    dst_ip = dst_asset["ip_address"]
    ports = _parse_ports(edge["port_spec"])
    proto = "tcp" if "TCP" in edge["protocol"].upper() else "ip"

    baseline_lines = [
        f"! Baseline Policy on Core L3 Switch (VRF {src_asset['vrf_name']} -> {dst_asset['vrf_name']})",
        f"ip access-list extended {acl_name}",
    ]
    proposed_lines = [
        f"! SOAR Microsegmentation Cut [{playbook_id}] ({src_asset['hostname']} -> {dst_asset['hostname']})",
        f"ip access-list extended {acl_name}",
        f" 5 remark AEGISCORE-SOAR-BLOCK-{playbook_id}",
    ]

    seq = 10
    for port in ports or ["any"]:
        if port == "any":
            baseline_lines.append(f" {seq} permit {proto} host {src_ip} host {dst_ip} log")
            proposed_lines.append(f" {seq} deny {proto} host {src_ip} host {dst_ip} log-input")
        else:
            baseline_lines.append(f" {seq} permit {proto} host {src_ip} host {dst_ip} eq {port}")
            proposed_lines.append(f" {seq} deny {proto} host {src_ip} host {dst_ip} eq {port} log-input")
        seq += 10

    baseline_lines.append(" 990 permit ip any any")
    proposed_lines.append(" 990 permit ip any any")
    return "\n".join(baseline_lines) + "\n", "\n".join(proposed_lines) + "\n"


def _generate_nftables_stanza(
    action_type: str,
    edge: Optional[Dict[str, Any]],
    src_asset: Optional[Dict[str, Any]],
    dst_asset: Optional[Dict[str, Any]],
    playbook_id: str,
) -> str:
    """Generate Linux nftables & ufw equivalent containment rules."""
    if action_type == "QUARANTINE_VLAN99" and src_asset:
        ip_addr = src_asset["ip_address"]
        return (
            f"# Linux Host / Gateway Containment [{playbook_id}]\n"
            f"nft add table inet aegiscore_quarantine\n"
            f"nft add chain inet aegiscore_quarantine input {{ type filter hook input priority 0\\; policy accept\\; }}\n"
            f"nft add rule inet aegiscore_quarantine input ip saddr {ip_addr} ip daddr != 10.50.50.10 counter log prefix \"AEGIS-QUARANTINE: \" drop\n"
            f"# UFW equivalent:\n"
            f"ufw insert 1 deny from {ip_addr} to any comment 'AegisCore {playbook_id}'\n"
        )

    if not edge or not src_asset or not dst_asset:
        return f"# Generic nftables drop [{playbook_id}]\n"

    src_ip = src_asset["ip_address"]
    dst_ip = dst_asset["ip_address"]
    ports = _parse_ports(edge["port_spec"])
    port_expr = f"{{ {', '.join(ports)} }}" if len(ports) > 1 else (ports[0] if ports else "445")
    ufw_rules = "\n".join(
        f"ufw insert 1 deny proto tcp from {src_ip} to {dst_ip} port {p} comment 'AegisCore {playbook_id}'"
        for p in (ports or ["445"])
    )

    return (
        f"# Linux nftables Microsegmentation Cut [{playbook_id}]\n"
        f"table inet aegiscore_soar {{\n"
        f"    chain forward_containment {{\n"
        f"        type filter hook forward priority -10; policy accept;\n"
        f"        ip saddr {src_ip} ip daddr {dst_ip} tcp dport {port_expr} counter log prefix \"AEGIS-CUT-{edge['edge_id']}: \" drop\n"
        f"    }}\n"
        f"}}\n"
        f"# UFW CLI Fallback:\n"
        f"{ufw_rules}\n"
    )


def propose_containment_playbook(
    db: "DatabaseManager",
    incident_id: Optional[str] = None,
    edge_id: Optional[str] = None,
    asset_id: Optional[str] = None,
    action_type: str = "CISCO_ACL_BLOCK",
    actor: str = "SOC_ANALYST",
) -> Dict[str, Any]:
    """Build a SOAR containment playbook with Cisco/nftables configs and unified diff."""
    playbook_id = f"PB-{uuid4().hex[:8].upper()}"

    edge = db.fetchone("SELECT * FROM firewall_edges WHERE edge_id = ?", (edge_id,)) if edge_id else None
    if edge and not asset_id:
        asset_id = edge["src_asset_id"]

    src_asset = db.fetchone("SELECT * FROM assets WHERE asset_id = ?", (asset_id,)) if asset_id else None
    dst_asset = (
        db.fetchone("SELECT * FROM assets WHERE asset_id = ?", (edge["dst_asset_id"],))
        if edge
        else None
    )

    baseline_cfg, proposed_cfg = _generate_cisco_stanza(
        action_type=action_type,
        edge=edge,
        src_asset=src_asset,
        dst_asset=dst_asset,
        playbook_id=playbook_id,
    )
    nft_cfg = _generate_nftables_stanza(
        action_type=action_type,
        edge=edge,
        src_asset=src_asset,
        dst_asset=dst_asset,
        playbook_id=playbook_id,
    )

    diff_lines = list(
        difflib.unified_diff(
            baseline_cfg.splitlines(keepends=True),
            proposed_cfg.splitlines(keepends=True),
            fromfile="running-config.baseline",
            tofile=f"running-config.soar-{playbook_id}",
        )
    )
    diff_text = "".join(diff_lines)

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO soar_playbooks (
                playbook_id, incident_id, action_type, target_asset_id, target_edge_id,
                generated_cisco_acl, generated_nftables, config_diff,
                execution_status, executed_by, executed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', NULL, NULL)
            """,
            (
                playbook_id,
                incident_id,
                action_type,
                asset_id,
                edge_id,
                proposed_cfg,
                nft_cfg,
                diff_text,
            ),
        )

    append_ledger_entry(
        db,
        actor=actor,
        action="SOAR_PLAYBOOK_PROPOSED",
        entity_type="PLAYBOOK",
        entity_id=playbook_id,
        payload={
            "incident_id": incident_id,
            "action_type": action_type,
            "target_edge_id": edge_id,
            "target_asset_id": asset_id,
        },
    )

    return db.fetchone("SELECT * FROM soar_playbooks WHERE playbook_id = ?", (playbook_id,)) or {}


def execute_playbook(
    db: "DatabaseManager",
    playbook_id: str,
    actor: str = "SOC_ANALYST",
) -> Dict[str, Any]:
    """Execute a proposed SOAR playbook against the virtualized network/asset state."""
    pb = db.fetchone("SELECT * FROM soar_playbooks WHERE playbook_id = ?", (playbook_id,))
    if not pb:
        raise ValueError(f"Playbook {playbook_id} not found")

    now_iso = _utc_iso()
    with db.transaction() as conn:
        if pb["target_edge_id"]:
            conn.execute(
                "UPDATE firewall_edges SET action = 'DENY', updated_at = ? WHERE edge_id = ?",
                (now_iso, pb["target_edge_id"]),
            )
        if pb["action_type"] == "QUARANTINE_VLAN99" and pb["target_asset_id"]:
            conn.execute(
                """
                UPDATE assets
                SET compromise_state = 'CONTAINED', vlan_id = 99, risk_score = MAX(10.0, risk_score * 0.35), last_seen = ?
                WHERE asset_id = ?
                """,
                (now_iso, pb["target_asset_id"]),
            )
        elif pb["target_asset_id"] and pb["action_type"] in ("CISCO_ACL_BLOCK", "NFTABLES_DROP"):
            conn.execute(
                "UPDATE assets SET risk_score = MAX(15.0, risk_score * 0.75), last_seen = ? WHERE asset_id = ?",
                (now_iso, pb["target_asset_id"]),
            )

        if pb["incident_id"]:
            conn.execute(
                "UPDATE correlated_incidents SET status = 'CONTAINED', updated_at = ? WHERE incident_id = ?",
                (now_iso, pb["incident_id"]),
            )

        conn.execute(
            """
            UPDATE soar_playbooks
            SET execution_status = 'EXECUTED', executed_by = ?, executed_at = ?
            WHERE playbook_id = ?
            """,
            (actor, now_iso, playbook_id),
        )

    append_ledger_entry(
        db,
        actor=actor,
        action="SOAR_PLAYBOOK_EXECUTED",
        entity_type="PLAYBOOK",
        entity_id=playbook_id,
        payload={
            "action_type": pb["action_type"],
            "target_edge_id": pb["target_edge_id"],
            "target_asset_id": pb["target_asset_id"],
            "incident_id": pb["incident_id"],
        },
    )

    return db.fetchone("SELECT * FROM soar_playbooks WHERE playbook_id = ?", (playbook_id,)) or {}


def rollback_playbook(
    db: "DatabaseManager",
    playbook_id: str,
    actor: str = "SOC_ANALYST",
) -> Dict[str, Any]:
    """Rollback an executed SOAR playbook to restore baseline ACL/VLAN state."""
    pb = db.fetchone("SELECT * FROM soar_playbooks WHERE playbook_id = ?", (playbook_id,))
    if not pb:
        raise ValueError(f"Playbook {playbook_id} not found")

    now_iso = _utc_iso()
    with db.transaction() as conn:
        if pb["target_edge_id"]:
            conn.execute(
                "UPDATE firewall_edges SET action = 'PERMIT', updated_at = ? WHERE edge_id = ?",
                (now_iso, pb["target_edge_id"]),
            )
        if pb["action_type"] == "QUARANTINE_VLAN99" and pb["target_asset_id"]:
            asset_row = conn.execute(
                "SELECT vrf_name FROM assets WHERE asset_id = ?",
                (pb["target_asset_id"],),
            ).fetchone()
            vrf_vlan = {
                "VRF-CORP": 10,
                "VRF-DMZ": 20,
                "VRF-CORE": 30,
                "VRF-DATA": 40,
                "VRF-MGMT": 50,
            }
            orig_vlan = vrf_vlan.get(asset_row["vrf_name"] if asset_row else "VRF-CORP", 10)
            conn.execute(
                "UPDATE assets SET compromise_state = 'COMPROMISED', vlan_id = ?, last_seen = ? WHERE asset_id = ?",
                (orig_vlan, now_iso, pb["target_asset_id"]),
            )
        if pb["incident_id"]:
            conn.execute(
                "UPDATE correlated_incidents SET status = 'OPEN', updated_at = ? WHERE incident_id = ?",
                (now_iso, pb["incident_id"]),
            )
        conn.execute(
            "UPDATE soar_playbooks SET execution_status = 'ROLLED_BACK', executed_by = ?, executed_at = ? WHERE playbook_id = ?",
            (actor, now_iso, playbook_id),
        )

    append_ledger_entry(
        db,
        actor=actor,
        action="SOAR_PLAYBOOK_ROLLED_BACK",
        entity_type="PLAYBOOK",
        entity_id=playbook_id,
        payload={
            "target_edge_id": pb["target_edge_id"],
            "target_asset_id": pb["target_asset_id"],
        },
    )

    return db.fetchone("SELECT * FROM soar_playbooks WHERE playbook_id = ?", (playbook_id,)) or {}
