"""1-Command Launcher for AegisCore XDR & SOAR.

Initializes the thread-safe SQLite WAL database, seeds the multi-VLAN enterprise
topology, Sigma-inspired rules, and initial APT kill-chain telemetry, verifies
the SHA-256 forensic audit ledger, and launches the HTTP Command Center on
127.0.0.1:8095.
"""

from __future__ import annotations

import argparse
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.adversary_sim import seed_initial_telemetry_and_incident
from core.audit_ledger import verify_chain
from core.db import DatabaseManager, seed_database_if_empty
from core.rule_engine import DEFAULT_RULES_CATALOG
from server import create_server


def bootstrap_platform(db_path: str, reset_db: bool = False) -> DatabaseManager:
    """Initialize SQLite schema, enterprise topology, rules, and initial APT scenario."""
    if reset_db:
        for suffix in ("", "-wal", "-shm"):
            p = f"{db_path}{suffix}"
            if os.path.exists(p):
                os.remove(p)

    db = DatabaseManager(db_path)
    seed_database_if_empty(db, DEFAULT_RULES_CATALOG)
    seed_initial_telemetry_and_incident(db)
    return db


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch AegisCore XDR & SOAR Platform")
    parser.add_argument("--host", default="127.0.0.1", help="Bind IP address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8095, help="Bind port (default: 8095)")
    parser.add_argument(
        "--db-path",
        default=os.path.join(PROJECT_ROOT, "data", "aegiscore.db"),
        help="Path to SQLite WAL database",
    )
    parser.add_argument("--reset-db", action="store_true", help="Rebuild and re-seed database from scratch")
    args = parser.parse_args()

    db = bootstrap_platform(args.db_path, reset_db=args.reset_db)
    ledger_status = verify_chain(db)
    assets_n = (db.fetchone("SELECT COUNT(*) AS cnt FROM assets") or {}).get("cnt", 0)
    events_n = (db.fetchone("SELECT COUNT(*) AS cnt FROM telemetry_events") or {}).get("cnt", 0)
    inc_n = (db.fetchone("SELECT COUNT(*) AS cnt FROM correlated_incidents") or {}).get("cnt", 0)

    httpd = create_server(args.host, args.port, db, base_dir=PROJECT_ROOT)

    print("=" * 72)
    print("  AegisCore XDR & SOAR  |  Enterprise Detection & Microsegmentation")
    print("=" * 72)
    print(f"  Command Center URL : http://{args.host}:{args.port}")
    print(f"  SQLite WAL Store   : {args.db_path}")
    print(f"  Topology Seeded    : {assets_n} assets | {events_n} events | {inc_n} correlated incidents")
    print(f"  Forensic Ledger    : valid={ledger_status['valid']} ({ledger_status['total_entries']} chained entries)")
    print("-" * 72)
    print("  RBAC Demo Credentials:")
    print("    admin   / AegisAdmin!2026  (Full SOAR Execute/Rollback + Rule Edit)")
    print("    analyst / AegisSoc!2026    (SOC Triage, Graph Cut Sim, Playbook Propose)")
    print("    auditor / AegisAudit!2026  (Read-Only Forensics & Ledger Verification)")
    print("=" * 72)
    print("  Press Ctrl+C to shut down cleanly.")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[AegisCore] Shutting down HTTP server and closing SQLite connections...")
    finally:
        httpd.server_close()
        db.close_all()


if __name__ == "__main__":
    main()
