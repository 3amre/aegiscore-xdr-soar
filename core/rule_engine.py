"""Detection-as-Code DSL compiler and sliding-window stateful kill-chain correlator.

Supports:
- Sigma-inspired JSON DSL compilation (`all`, `any`, `not`, `eq`, `neq`, `in`,
  `contains`, `icontains`, `regex`, `gte`, `lte`, `cidr_match`).
- Single-event, Threshold (sliding window count), and Multi-Stage Kill-Chain
  Sequence correlation with cross-asset pivot tracking.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from .attack_graph import find_lateral_movement_paths, rank_mitigation_cuts
from .audit_ledger import append_ledger_entry

if TYPE_CHECKING:
    from .db import DatabaseManager

KILL_CHAIN_STAGES = [
    "RECON",
    "CREDENTIAL_ACCESS",
    "LATERAL_MOVEMENT",
    "EXFILTRATION",
]

_TACTIC_TO_STAGE = {
    "Reconnaissance": "RECON",
    "Discovery": "RECON",
    "Initial Access": "RECON",
    "Execution": "RECON",
    "Credential Access": "CREDENTIAL_ACCESS",
    "Privilege Escalation": "CREDENTIAL_ACCESS",
    "Lateral Movement": "LATERAL_MOVEMENT",
    "Collection": "EXFILTRATION",
    "Command and Control": "EXFILTRATION",
    "Exfiltration": "EXFILTRATION",
}

_SEVERITY_WEIGHT = {
    "INFO": 5.0,
    "LOW": 15.0,
    "MEDIUM": 35.0,
    "HIGH": 65.0,
    "CRITICAL": 90.0,
}


DEFAULT_RULES_CATALOG: List[Dict[str, Any]] = [
    {
        "rule_id": "AEG-RULE-001",
        "title": "Encoded PowerShell Execution via Phishing Dropper",
        "description": "Detects obfuscated PowerShell invocation (-enc / FromBase64String) on corporate endpoints.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059.001",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "Tune out signed SCCM/Intune deployment wrappers running from C:\\Program Files.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "PROCESS_EXEC"},
                {"field": "domain_or_process", "op": "regex", "value": r"(?i)(powershell|pwsh).*(-enc|-encodedcommand|frombase64|iex)"},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-002",
        "title": "Internal Network Service Sweep (Port Scan)",
        "description": "Flags rapid multi-destination or multi-port reconnaissance probes from a single internal asset.",
        "enabled": True,
        "severity": "MEDIUM",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046",
        "rule_type": "THRESHOLD",
        "false_positive_notes": "Exclude authorized vulnerability scanners in VLAN 50 (AEGIS-SIEM-01).",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "NETFLOW"},
                {"field": "bytes_out", "op": "lte", "value": 512},
                {"field": "dst_port", "op": "in", "value": [22, 88, 135, 389, 445, 3389, 5432, 5985]},
            ],
            "group_by": "src_asset_id",
            "window_sec": 300,
            "count_gte": 3,
        },
    },
    {
        "rule_id": "AEG-RULE-003",
        "title": "Kerberoasting RC4 TGS Ticket Surge",
        "description": "Detects bursts of Kerberos TGS requests targeting service SPNs indicative of offline cracking.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1558.003",
        "rule_type": "THRESHOLD",
        "false_positive_notes": "Monitor rc4_downgrade flag; legitimate modern AD services use AES256-CTS.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "AUTH_KERBEROS"},
                {"field": "domain_or_process", "op": "icontains", "value": "RC4_HMAC"},
            ],
            "group_by": "src_asset_id",
            "window_sec": 600,
            "count_gte": 2,
        },
    },
    {
        "rule_id": "AEG-RULE-004",
        "title": "NTLM Password Spray Across Core Assets",
        "description": "Detects repeated failed NTLM authentications from a workstation or bastion within 5 minutes.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.003",
        "rule_type": "THRESHOLD",
        "false_positive_notes": "Ignore single typos; threshold >= 3 suppresses normal user lockouts.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "AUTH_NTLM"},
                {"field": "domain_or_process", "op": "icontains", "value": "LOGON_FAILURE"},
            ],
            "group_by": "src_asset_id",
            "window_sec": 300,
            "count_gte": 3,
        },
    },
    {
        "rule_id": "AEG-RULE-005",
        "title": "LSASS Credential Memory Dump Attempt",
        "description": "Detects comsvcs.dll MiniDump or mimikatz-style access targeting lsass.exe.",
        "enabled": True,
        "severity": "CRITICAL",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1003.001",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "Very low FP; whitelist signed EDR memory integrity checks only.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "PROCESS_EXEC"},
                {"field": "domain_or_process", "op": "regex", "value": r"(?i)(lsass|comsvcs\.dll.*minidump|sekurlsa)"},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-006",
        "title": "SMB Admin Share Lateral Movement (C$/ADMIN$)",
        "description": "Detects cross-VLAN SMB 445 administrative share access toward Identity or Data tiers.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.002",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "Restrict legitimate admin tools to ADM-JUMP-01 with MFA enforcement.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "SMB_LATERAL"},
                {"field": "dst_port", "op": "eq", "value": 445},
                {"field": "dst_ip", "op": "cidr_match", "value": "10.30.0.0/16"},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-007",
        "title": "WinRM Remote Execution to Tier-0 / Crown Jewel",
        "description": "Detects PowerShell Remoting / WinRM (5985/5986) toward Domain Controllers or SQL servers.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.006",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "Baseline Ansible/automation service accounts before enforcing auto-containment.",
        "dsl": {
            "all": [
                {"field": "dst_port", "op": "in", "value": [5985, 5986]},
                {"field": "dst_ip", "op": "cidr_match", "value": "10.30.0.0/14"},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-008",
        "title": "SSH Lateral Hop Into Database VLAN 40",
        "description": "Detects unexpected SSH session from compromised core host into Crown-Jewel VLAN 40.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.004",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "Exclude scheduled immutable backup pulls from VAULT-BAK-01.",
        "dsl": {
            "all": [
                {"field": "dst_port", "op": "eq", "value": 22},
                {"field": "dst_ip", "op": "cidr_match", "value": "10.40.40.0/24"},
                {"field": "src_ip", "op": "neq", "value": "10.10.10.50"},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-009",
        "title": "High-Entropy DNS Tunneling / DGA Exfiltration",
        "description": "Flags DNS queries with Shannon entropy >= 3.55 bits/char indicative of covert exfiltration.",
        "enabled": True,
        "severity": "CRITICAL",
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "T1048.003",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "DKIM/SPF TXT lookups and CDN hash subdomains may reach ~3.4; 3.55+ avoids CDN noise.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "DNS_QUERY"},
                {"field": "entropy_score", "op": "gte", "value": 3.55},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-010",
        "title": "EWMA Statistical Egress Volume Spike (Z >= 3.0)",
        "description": "Detects outbound byte anomalies exceeding 3 standard deviations above EWMA host baseline.",
        "enabled": True,
        "severity": "CRITICAL",
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "T1041",
        "rule_type": "SINGLE_EVENT",
        "false_positive_notes": "EWMA adapts automatically to nightly backup windows; verify z_score >= 3.0.",
        "dsl": {
            "all": [
                {"field": "z_score", "op": "gte", "value": 3.0},
                {"field": "bytes_out", "op": "gte", "value": 500000},
            ]
        },
    },
    {
        "rule_id": "AEG-RULE-011",
        "title": "Periodic HTTPS C2 Beacon Channel",
        "description": "Flags repeated outbound TLS 443 flows to external IP addresses exhibiting C2 cadence.",
        "enabled": True,
        "severity": "HIGH",
        "mitre_tactic": "Command and Control",
        "mitre_technique": "T1071.001",
        "rule_type": "THRESHOLD",
        "false_positive_notes": "Combine with Coefficient of Variation (CV <= 0.18) in analytics_math to filter browsers.",
        "dsl": {
            "all": [
                {"field": "event_type", "op": "eq", "value": "HTTP_EGRESS"},
                {"field": "dst_port", "op": "eq", "value": 443},
                {"field": "dst_ip", "op": "cidr_match", "value": "198.51.100.0/24"},
            ],
            "group_by": "src_asset_id",
            "window_sec": 900,
            "count_gte": 4,
        },
    },
    {
        "rule_id": "AEG-RULE-012",
        "title": "APT Multi-Stage Kill Chain (Recon -> Creds -> Lateral -> Exfil)",
        "description": "Stateful sequence rule correlating full attacker progression across segmented VLANs.",
        "enabled": True,
        "severity": "CRITICAL",
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "T1041",
        "rule_type": "SEQUENCE",
        "false_positive_notes": "Requires >= 3 ordered kill-chain stages within 1800s; near-zero false positive rate.",
        "dsl": {
            "stages": ["RECON", "CREDENTIAL_ACCESS", "LATERAL_MOVEMENT", "EXFILTRATION"],
            "window_sec": 1800,
            "min_stages": 3,
        },
    },
]


def _extract_field(event: Dict[str, Any], field: str) -> Any:
    if field in event:
        return event[field]
    raw = event.get("raw_payload_json")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return parsed.get(field)
        except Exception:
            return None
    if isinstance(raw, dict):
        return raw.get(field)
    return None


def _eval_leaf(cond: Dict[str, Any], event: Dict[str, Any]) -> bool:
    field = cond.get("field", "")
    op = cond.get("op", "eq")
    expected = cond.get("value")
    actual = _extract_field(event, field)

    if op == "eq":
        return actual == expected
    if op == "neq":
        return actual != expected
    if op == "in":
        return actual in (expected or [])
    if op == "contains":
        return actual is not None and str(expected) in str(actual)
    if op == "icontains":
        return actual is not None and str(expected).lower() in str(actual).lower()
    if op == "startswith":
        return actual is not None and str(actual).startswith(str(expected))
    if op == "regex":
        if actual is None:
            return False
        return bool(re.search(str(expected), str(actual)))
    if op in ("gte", "lte", "gt", "lt"):
        if actual is None:
            return False
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if op == "gte":
            return a_num >= e_num
        if op == "lte":
            return a_num <= e_num
        if op == "gt":
            return a_num > e_num
        return a_num < e_num
    if op == "cidr_match":
        if not actual or not expected:
            return False
        try:
            ip_obj = ipaddress.ip_address(str(actual))
            net_obj = ipaddress.ip_network(str(expected), strict=False)
            return ip_obj in net_obj
        except ValueError:
            return False
    raise ValueError(f"Unsupported DSL operator: {op}")


class RuleCompiler:
    """Compiles Sigma-inspired JSON DSL nodes into executable event predicates."""

    @classmethod
    def compile_node(cls, node: Dict[str, Any]) -> Callable[[Dict[str, Any]], bool]:
        if "all" in node:
            sub_preds = [cls.compile_node(child) for child in node["all"]]
            return lambda ev: all(pred(ev) for pred in sub_preds)
        if "any" in node:
            sub_preds = [cls.compile_node(child) for child in node["any"]]
            return lambda ev: any(pred(ev) for pred in sub_preds)
        if "not" in node:
            inner = cls.compile_node(node["not"])
            return lambda ev: not inner(ev)
        if "field" in node and "op" in node:
            # Validate regex/cidr at compile time so malformed rules fail fast
            if node["op"] == "regex":
                re.compile(str(node.get("value", "")))
            if node["op"] == "cidr_match":
                ipaddress.ip_network(str(node.get("value", "")), strict=False)
            return lambda ev, c=node: _eval_leaf(c, ev)
        raise ValueError(f"Invalid DSL node structure: {node}")

    @classmethod
    def test_rule_against_events(
        cls,
        rule_def: Dict[str, Any],
        events: Sequence[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Compile and evaluate a rule draft against historical telemetry without mutating DB."""
        dsl = rule_def.get("dsl") or rule_def.get("rule_dsl_json")
        if isinstance(dsl, str):
            dsl = json.loads(dsl)
        if not isinstance(dsl, dict):
            raise ValueError("Rule DSL must be a JSON object")

        rule_type = rule_def.get("rule_type", "SINGLE_EVENT")
        ordered = sorted(events, key=lambda e: float(e.get("ts_epoch", 0.0)))

        if rule_type == "SEQUENCE":
            stages = dsl.get("stages", KILL_CHAIN_STAGES)
            return {
                "compiled_ok": True,
                "rule_type": rule_type,
                "total_events_scanned": len(ordered),
                "matched_count": 0,
                "note": f"Sequence rules correlate stages {stages} across sliding windows.",
                "matched_events": [],
            }

        pred = cls.compile_node(dsl)
        raw_matches = [ev for ev in ordered if pred(ev)]

        if rule_type == "THRESHOLD":
            group_field = str(dsl.get("group_by", "src_asset_id"))
            window_sec = float(dsl.get("window_sec", 300))
            count_gte = int(dsl.get("count_gte", 3))
            grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
            for ev in raw_matches:
                grouped[str(ev.get(group_field) or "UNKNOWN")].append(ev)

            triggered: List[Dict[str, Any]] = []
            for _, group_evs in grouped.items():
                left = 0
                for right in range(len(group_evs)):
                    while float(group_evs[right]["ts_epoch"]) - float(group_evs[left]["ts_epoch"]) > window_sec:
                        left += 1
                    if right - left + 1 >= count_gte:
                        triggered.extend(group_evs[left : right + 1])
            # Deduplicate while preserving order
            seen = set()
            unique_hits = []
            for ev in triggered:
                if ev["event_id"] not in seen:
                    seen.add(ev["event_id"])
                    unique_hits.append(ev)
            final_matches = unique_hits
        else:
            final_matches = raw_matches

        fp_estimate = round((len(final_matches) / max(1, len(ordered))) * 100.0, 2)
        return {
            "compiled_ok": True,
            "rule_type": rule_type,
            "total_events_scanned": len(ordered),
            "matched_count": len(final_matches),
            "match_rate_pct": fp_estimate,
            "matched_events": final_matches[:25],
        }


class StatefulCorrelator:
    """Evaluates rules and correlates multi-stage kill-chain incidents over sliding windows."""

    def __init__(self, db: "DatabaseManager") -> None:
        self.db = db

    def correlate(self, window_sec: float = 2400.0, actor: str = "AEGIS_CORRELATOR") -> Dict[str, Any]:
        """Run full rule evaluation + kill-chain state machine over recent telemetry."""
        rules = self.db.fetchall("SELECT * FROM detection_rules WHERE enabled = 1 ORDER BY rule_id")
        events = self.db.fetchall("SELECT * FROM telemetry_events ORDER BY ts_epoch ASC")
        assets = {a["asset_id"]: a for a in self.db.fetchall("SELECT * FROM assets")}

        rule_hits: Dict[str, int] = defaultdict(int)
        # Collect per-event detections: list of (event, rule, stage)
        detections: List[Tuple[Dict[str, Any], Dict[str, Any], str]] = []

        for rule in rules:
            rule_type = rule["rule_type"]
            if rule_type == "SEQUENCE":
                continue
            try:
                dsl = json.loads(rule["rule_dsl_json"])
                pred = RuleCompiler.compile_node(dsl)
            except Exception:
                continue

            matched = [ev for ev in events if pred(ev)]
            if rule_type == "THRESHOLD":
                group_field = str(dsl.get("group_by", "src_asset_id"))
                r_win = float(dsl.get("window_sec", 300))
                count_gte = int(dsl.get("count_gte", 3))
                grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
                for ev in matched:
                    grouped[str(ev.get(group_field) or "UNKNOWN")].append(ev)

                triggered_ids = set()
                for _, group_evs in grouped.items():
                    left = 0
                    for right in range(len(group_evs)):
                        while float(group_evs[right]["ts_epoch"]) - float(group_evs[left]["ts_epoch"]) > r_win:
                            left += 1
                        if right - left + 1 >= count_gte:
                            for idx in range(left, right + 1):
                                triggered_ids.add(group_evs[idx]["event_id"])
                final_matched = [ev for ev in matched if ev["event_id"] in triggered_ids]
            else:
                final_matched = matched

            rule_hits[rule["rule_id"]] = len(final_matched)
            stage = _TACTIC_TO_STAGE.get(rule["mitre_tactic"], "RECON")
            for ev in final_matched:
                detections.append((ev, rule, stage))

        # Update rule hit counts
        with self.db.transaction() as conn:
            for rule in rules:
                conn.execute(
                    "UPDATE detection_rules SET hit_count = ? WHERE rule_id = ?",
                    (rule_hits.get(rule["rule_id"], 0), rule["rule_id"]),
                )

        # Build connected attacker campaigns via pivot tracking across src -> dst
        detections.sort(key=lambda item: float(item[0]["ts_epoch"]))
        campaigns: List[Dict[str, Any]] = []

        for ev, rule, stage in detections:
            src_id = ev.get("src_asset_id")
            dst_id = ev.get("dst_asset_id")
            ts = float(ev["ts_epoch"])

            # Ignore pure benign noise unless matched by rule (rules already filter noise)
            attached_campaign: Optional[Dict[str, Any]] = None
            for camp in reversed(campaigns):
                if ts - camp["last_ts"] > window_sec:
                    continue
                if src_id in camp["touched_assets"] or (dst_id and dst_id in camp["touched_assets"] and stage != "RECON"):
                    attached_campaign = camp
                    break

            if attached_campaign is None:
                attached_campaign = {
                    "primary_asset_id": src_id,
                    "target_asset_id": dst_id or src_id,
                    "touched_assets": {src_id} | ({dst_id} if dst_id else set()),
                    "stages": set(),
                    "stage_order": [],
                    "techniques": set(),
                    "event_ids": [],
                    "max_severity": "LOW",
                    "max_entropy": 0.0,
                    "max_z": 0.0,
                    "first_ts": ts,
                    "last_ts": ts,
                }
                campaigns.append(attached_campaign)

            attached_campaign["last_ts"] = ts
            if src_id:
                attached_campaign["touched_assets"].add(src_id)
            if dst_id and stage in ("CREDENTIAL_ACCESS", "LATERAL_MOVEMENT", "EXFILTRATION"):
                attached_campaign["touched_assets"].add(dst_id)
                if assets.get(dst_id, {}).get("zone") != "EXTERNAL_GATEWAY":
                    attached_campaign["target_asset_id"] = dst_id
            if stage not in attached_campaign["stages"]:
                attached_campaign["stages"].add(stage)
                attached_campaign["stage_order"].append(stage)
            attached_campaign["techniques"].add(rule["mitre_technique"])
            if ev["event_id"] not in attached_campaign["event_ids"]:
                attached_campaign["event_ids"].append(ev["event_id"])
            if _SEVERITY_WEIGHT.get(rule["severity"], 0) > _SEVERITY_WEIGHT.get(attached_campaign["max_severity"], 0):
                attached_campaign["max_severity"] = rule["severity"]
            attached_campaign["max_entropy"] = max(attached_campaign["max_entropy"], float(ev.get("entropy_score", 0.0)))
            attached_campaign["max_z"] = max(attached_campaign["max_z"], float(ev.get("z_score", 0.0)))

        # Filter to meaningful campaigns (>= 2 stages or >= 2 high-confidence events)
        meaningful = [
            c
            for c in campaigns
            if len(c["stages"]) >= 2 or (len(c["event_ids"]) >= 2 and _SEVERITY_WEIGHT.get(c["max_severity"], 0) >= 65.0)
        ]

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"
        created_incidents: List[Dict[str, Any]] = []

        # Preserve manually CONTAINED/RESOLVED incidents if already present for same primary asset
        existing_rows = self.db.fetchall("SELECT * FROM correlated_incidents")
        existing_by_primary = {r["primary_asset_id"]: r for r in existing_rows}

        # Update asset risk scores & compromise state based on detections
        asset_risk_acc: Dict[str, float] = defaultdict(float)
        compromised_assets = set()
        suspicious_assets = set()

        for camp in meaningful:
            stage_count = len(camp["stages"])
            stat_bonus = min(15.0, camp["max_entropy"] * 2.0 + max(0.0, camp["max_z"]) * 1.8)
            confidence = round(min(99.4, stage_count * 21.0 + _SEVERITY_WEIGHT.get(camp["max_severity"], 35.0) * 0.25 + stat_bonus), 1)
            highest_stage = "RECON"
            for st in reversed(KILL_CHAIN_STAGES):
                if st in camp["stages"]:
                    highest_stage = st
                    break

            primary_id = camp["primary_asset_id"]
            target_id = camp["target_asset_id"] or primary_id
            for aid in camp["touched_assets"]:
                if aid and aid in assets and assets[aid]["zone"] != "EXTERNAL_GATEWAY":
                    asset_risk_acc[aid] = max(asset_risk_acc[aid], confidence)
                    if stage_count >= 3 or highest_stage in ("LATERAL_MOVEMENT", "EXFILTRATION"):
                        compromised_assets.add(aid)
                    else:
                        suspicious_assets.add(aid)

            # Calculate recommended min-cut mitigations for this campaign
            cuts = rank_mitigation_cuts(self.db, source_ids=[primary_id] if primary_id else None)
            cut_summary = [
                {
                    "edge_id": c["edge_id"],
                    "acl_name": c["acl_name"],
                    "src_hostname": c["src_hostname"],
                    "dst_hostname": c["dst_hostname"],
                    "mitigation_score": c["mitigation_score"],
                }
                for c in cuts[:3]
            ]

            primary_name = assets.get(primary_id, {}).get("hostname", primary_id or "UNKNOWN")
            target_name = assets.get(target_id, {}).get("hostname", target_id or "UNKNOWN")
            title = f"Multi-Stage APT Intrusion: {primary_name} -> {target_name} ({highest_stage})"

            existing = existing_by_primary.get(primary_id)
            if existing:
                inc_id = existing["incident_id"]
                status = existing["status"]
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE correlated_incidents
                        SET title = ?, severity = ?, kill_chain_stage = ?,
                            confidence_score = ?, target_asset_id = ?,
                            mitre_techniques_json = ?, evidence_event_ids_json = ?,
                            recommended_cut_edges_json = ?, updated_at = ?
                        WHERE incident_id = ?
                        """,
                        (
                            title,
                            camp["max_severity"],
                            highest_stage,
                            confidence,
                            target_id,
                            json.dumps(sorted(camp["techniques"])),
                            json.dumps(camp["event_ids"]),
                            json.dumps(cut_summary),
                            now_iso,
                            inc_id,
                        ),
                    )
            else:
                inc_id = f"INC-{uuid4().hex[:8].upper()}"
                status = "OPEN"
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO correlated_incidents (
                            incident_id, title, status, severity, kill_chain_stage,
                            confidence_score, primary_asset_id, target_asset_id,
                            mitre_techniques_json, evidence_event_ids_json,
                            recommended_cut_edges_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            inc_id,
                            title,
                            status,
                            camp["max_severity"],
                            highest_stage,
                            confidence,
                            primary_id,
                            target_id,
                            json.dumps(sorted(camp["techniques"])),
                            json.dumps(camp["event_ids"]),
                            json.dumps(cut_summary),
                            now_iso,
                            now_iso,
                        ),
                    )
                append_ledger_entry(
                    self.db,
                    actor=actor,
                    action="INCIDENT_CORRELATED",
                    entity_type="INCIDENT",
                    entity_id=inc_id,
                    payload={
                        "title": title,
                        "stages": camp["stage_order"],
                        "confidence": confidence,
                        "evidence_count": len(camp["event_ids"]),
                    },
                )

            created_incidents.append(
                {
                    "incident_id": inc_id,
                    "title": title,
                    "status": status,
                    "severity": camp["max_severity"],
                    "kill_chain_stage": highest_stage,
                    "confidence_score": confidence,
                    "stages_observed": camp["stage_order"],
                    "evidence_count": len(camp["event_ids"]),
                }
            )

        # Update asset risk scores without overriding explicit CONTAINED status
        with self.db.transaction() as conn:
            for aid, asset in assets.items():
                if asset["compromise_state"] == "CONTAINED":
                    continue
                if aid in compromised_assets:
                    new_state = "COMPROMISED"
                    new_risk = max(float(asset["risk_score"]), round(asset_risk_acc[aid], 1))
                elif aid in suspicious_assets:
                    new_state = "SUSPICIOUS"
                    new_risk = max(float(asset["risk_score"]), round(asset_risk_acc[aid], 1))
                else:
                    new_state = asset["compromise_state"]
                    new_risk = float(asset["risk_score"])
                conn.execute(
                    "UPDATE assets SET compromise_state = ?, risk_score = ?, last_seen = ? WHERE asset_id = ?",
                    (new_state, new_risk, now_iso, aid),
                )

        # Update sequence rule hit count
        seq_hits = sum(1 for c in meaningful if len(c["stages"]) >= 3)
        self.db.execute(
            "UPDATE detection_rules SET hit_count = ? WHERE rule_id = 'AEG-RULE-012'",
            (seq_hits,),
        )

        return {
            "events_analyzed": len(events),
            "rules_evaluated": len(rules),
            "incidents_correlated": len(created_incidents),
            "incidents": created_incidents,
        }
