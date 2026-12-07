"""Cryptographic SHA-256 hash-chained forensic audit ledger.

Every security-relevant action (telemetry ingestion, incident correlation,
rule update, analyst login, SOAR containment/rollback) is appended in an
atomic serialized transaction. Tampering with any row invalidates both that
row's `entry_hash` and the `prev_hash` linkage of subsequent entries.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence
from uuid import uuid4

if TYPE_CHECKING:
    from .db import DatabaseManager

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def canonical_payload_hash(payload: Any) -> str:
    """Compute SHA-256 of deterministically serialized JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_entry_hash(
    seq_no: int,
    ts_iso: str,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    payload_hash: str,
    prev_hash: str,
) -> str:
    """Compute the chained SHA-256 digest binding sequence, metadata, and link."""
    preimage = "|".join(
        [
            str(seq_no),
            ts_iso,
            actor,
            action,
            entity_type,
            entity_id,
            payload_hash,
            prev_hash,
        ]
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def append_ledger_entry(
    db: "DatabaseManager",
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    payload: Any,
    ts_iso: Optional[str] = None,
) -> Dict[str, Any]:
    """Append a tamper-evident entry to `forensic_audit_chain` inside a write lock."""
    timestamp = ts_iso or utc_now_iso()
    entry_id = f"LED-{uuid4().hex[:12].upper()}"
    p_hash = canonical_payload_hash(payload)
    payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=True)

    with db.transaction() as conn:
        last_row = conn.execute(
            "SELECT seq_no, entry_hash FROM forensic_audit_chain ORDER BY seq_no DESC LIMIT 1"
        ).fetchone()
        if last_row is None:
            next_seq = 1
            prev_hash = GENESIS_HASH
        else:
            next_seq = int(last_row["seq_no"]) + 1
            prev_hash = str(last_row["entry_hash"])

        e_hash = compute_entry_hash(
            seq_no=next_seq,
            ts_iso=timestamp,
            actor=actor,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            payload_hash=p_hash,
            prev_hash=prev_hash,
        )

        conn.execute(
            """
            INSERT INTO forensic_audit_chain (
                seq_no, entry_id, ts_iso, actor, action,
                entity_type, entity_id, payload_json, payload_hash, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                entry_id,
                timestamp,
                actor,
                action,
                entity_type,
                entity_id,
                payload_json,
                p_hash,
                prev_hash,
                e_hash,
            ),
        )

    return {
        "seq_no": next_seq,
        "entry_id": entry_id,
        "ts_iso": timestamp,
        "actor": actor,
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "payload_hash": p_hash,
        "prev_hash": prev_hash,
        "entry_hash": e_hash,
    }


def verify_records(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify full cryptographic integrity over an ordered sequence of ledger rows."""
    expected_prev = GENESIS_HASH
    expected_seq = 1
    corrupted: List[Dict[str, Any]] = []

    for row in records:
        seq_no = int(row["seq_no"])
        ts_iso = str(row["ts_iso"])
        actor = str(row["actor"])
        action = str(row["action"])
        entity_type = str(row["entity_type"])
        entity_id = str(row["entity_id"])
        payload_hash = str(row["payload_hash"])
        prev_hash = str(row["prev_hash"])
        entry_hash = str(row["entry_hash"])

        # Re-verify stored payload digest if raw payload_json is available
        payload_ok = True
        if row.get("payload_json") is not None:
            try:
                parsed = json.loads(row["payload_json"])
                payload_ok = canonical_payload_hash(parsed) == payload_hash
            except Exception:
                payload_ok = False

        recomputed = compute_entry_hash(
            seq_no=seq_no,
            ts_iso=ts_iso,
            actor=actor,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
        )

        reasons: List[str] = []
        if seq_no != expected_seq:
            reasons.append("SEQUENCE_GAP")
        if prev_hash != expected_prev:
            reasons.append("BROKEN_PREV_LINK")
        if not payload_ok:
            reasons.append("PAYLOAD_MODIFIED")
        if recomputed != entry_hash:
            reasons.append("HASH_MISMATCH")

        if reasons:
            corrupted.append(
                {
                    "seq_no": seq_no,
                    "entry_id": row.get("entry_id"),
                    "reasons": reasons,
                    "expected_hash": recomputed,
                    "stored_hash": entry_hash,
                }
            )

        expected_prev = entry_hash
        expected_seq = seq_no + 1

    total = len(records)
    head_hash = str(records[-1]["entry_hash"]) if records else GENESIS_HASH
    return {
        "valid": len(corrupted) == 0,
        "total_entries": total,
        "checked_entries": total,
        "genesis_hash": GENESIS_HASH,
        "head_hash": head_hash,
        "first_corrupted_seq": corrupted[0]["seq_no"] if corrupted else None,
        "corrupted_count": len(corrupted),
        "corrupted_entries": corrupted,
    }


def verify_chain(db: "DatabaseManager") -> Dict[str, Any]:
    """Query the live `forensic_audit_chain` table and verify every link."""
    rows = db.fetchall(
        """
        SELECT seq_no, entry_id, ts_iso, actor, action,
               entity_type, entity_id, payload_json, payload_hash, prev_hash, entry_hash
        FROM forensic_audit_chain
        ORDER BY seq_no ASC
        """
    )
    return verify_records(rows)


def run_tamper_simulation_check(db: "DatabaseManager") -> Dict[str, Any]:
    """Perform a non-destructive in-memory tamper test on a clone of the ledger."""
    rows = db.fetchall(
        """
        SELECT seq_no, entry_id, ts_iso, actor, action,
               entity_type, entity_id, payload_json, payload_hash, prev_hash, entry_hash
        FROM forensic_audit_chain
        ORDER BY seq_no ASC
        """
    )
    live_result = verify_records(rows)
    if not rows:
        return {
            "live_chain_valid": live_result["valid"],
            "tamper_detected": False,
            "note": "Ledger is empty; no rows to tamper-test.",
        }

    # Clone middle row and alter its action string in memory only
    cloned = [dict(r) for r in rows]
    target_idx = len(cloned) // 2
    cloned[target_idx]["action"] = f"{cloned[target_idx]['action']}_TAMPERED"
    tamper_result = verify_records(cloned)

    return {
        "live_chain_valid": live_result["valid"],
        "live_head_hash": live_result["head_hash"],
        "simulated_target_seq": cloned[target_idx]["seq_no"],
        "tamper_detected": not tamper_result["valid"],
        "detected_reasons": tamper_result["corrupted_entries"][0]["reasons"]
        if tamper_result["corrupted_entries"]
        else [],
    }
