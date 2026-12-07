"""Multi-threaded HTTP server, RBAC HMAC-SHA256 auth, REST API, and SSE telemetry feed."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import time
import urllib.parse
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from core.adversary_sim import run_adversary_simulation
from core.analytics_math import analyze_asset_telemetry_anomalies
from core.attack_graph import (
    compute_blast_radius,
    find_lateral_movement_paths,
    rank_mitigation_cuts,
    simulate_edge_cut,
)
from core.audit_ledger import (
    append_ledger_entry,
    run_tamper_simulation_check,
    verify_chain,
)
from core.db import DatabaseManager
from core.rule_engine import RuleCompiler, StatefulCorrelator
from core.soar_responder import (
    execute_playbook,
    propose_containment_playbook,
    rollback_playbook,
)

# Ephemeral per-process HMAC secret unless overridden by environment
_SECRET_KEY = os.environ.get("AEGISCORE_SECRET_KEY", "").encode("utf-8") or secrets.token_bytes(32)
_PASSWORD_SALT = b"AegisCore-XDR-PBKDF2-Salt-v1"


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def _hash_password(password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), _PASSWORD_SALT, 120_000)


_RBAC_USERS: Dict[str, Dict[str, Any]] = {
    "admin": {
        "pw_hash": _hash_password("AegisAdmin!2026"),
        "role": "admin",
        "display_name": "Principal Security Architect",
    },
    "analyst": {
        "pw_hash": _hash_password("AegisSoc!2026"),
        "role": "soc_analyst",
        "display_name": "Tier-3 SOC Analyst",
    },
    "auditor": {
        "pw_hash": _hash_password("AegisAudit!2026"),
        "role": "auditor",
        "display_name": "Compliance & Forensics Auditor",
    },
}


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def create_hmac_token(username: str, role: str, ttl_sec: int = 28800) -> str:
    """Issue a signed HMAC-SHA256 bearer token (JWT-compatible compact structure)."""
    header = _b64u_encode(json.dumps({"alg": "HS256", "typ": "AEGIS"}).encode("utf-8"))
    now = int(time.time())
    payload = _b64u_encode(
        json.dumps(
            {
                "sub": username,
                "role": role,
                "iat": now,
                "exp": now + ttl_sec,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(_SECRET_KEY, signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64u_encode(sig)}"


def verify_hmac_token(token: str) -> Optional[Dict[str, Any]]:
    """Verify HMAC-SHA256 signature and expiration using constant-time comparison."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(_SECRET_KEY, signing_input, hashlib.sha256).digest()
        provided_sig = _b64u_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        claims = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        return claims
    except Exception:
        return None


class AegisServerContext:
    """Shared application state injected into HTTP request handlers."""

    def __init__(self, db: DatabaseManager, base_dir: str) -> None:
        self.db = db
        self.base_dir = os.path.abspath(base_dir)
        self.web_dir = os.path.join(self.base_dir, "web")
        self.artifacts_dir = os.path.join(self.base_dir, "enterprise-artifacts")
        self.start_time = time.time()


class AegisRequestHandler(BaseHTTPRequestHandler):
    """REST API + SSE + static asset handler for AegisCore XDR & SOAR."""

    server_version = "AegisCore-XDR/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def ctx(self) -> AegisServerContext:
        return self.server.aegis_ctx  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("Invalid Content-Length")
        if length <= 0:
            return {}
        if length > 2_000_000:
            raise ValueError("Payload too large")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _authenticate(self, allowed_roles: Optional[Tuple[str, ...]] = None) -> Optional[Dict[str, Any]]:
        auth_header = self.headers.get("Authorization", "")
        token = ""
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
        else:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if "token" in qs and qs["token"]:
                token = qs["token"][0]

        claims = verify_hmac_token(token) if token else None
        if claims is None:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized: valid Bearer token required"})
            return None
        if allowed_roles and claims.get("role") not in allowed_roles:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": f"Forbidden: role '{claims.get('role')}' lacks permission ({', '.join(allowed_roles)} required)"},
            )
            return None
        return claims

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/api/"):
            self._route_get_api(path, qs)
            return
        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        self._route_post_api(path)

    def _route_get_api(self, path: str, qs: Dict[str, List[str]]) -> None:
        db = self.ctx.db
        try:
            if path == "/api/health":
                assets_cnt = (db.fetchone("SELECT COUNT(*) AS c FROM assets") or {}).get("c", 0)
                events_cnt = (db.fetchone("SELECT COUNT(*) AS c FROM telemetry_events") or {}).get("c", 0)
                inc_cnt = (db.fetchone("SELECT COUNT(*) AS c FROM correlated_incidents") or {}).get("c", 0)
                ledger_ok = verify_chain(db)["valid"]
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ONLINE",
                        "product": "AegisCore XDR & SOAR",
                        "uptime_sec": round(time.time() - self.ctx.start_time, 1),
                        "ledger_valid": ledger_ok,
                        "assets": assets_cnt,
                        "events": events_cnt,
                        "incidents": inc_cnt,
                    },
                )
                return

            if path == "/api/stream":
                claims = self._authenticate()
                if claims is None:
                    return
                self._handle_sse_stream(claims)
                return

            claims = self._authenticate()
            if claims is None:
                return

            if path == "/api/auth/session":
                self._send_json(HTTPStatus.OK, {"user": claims["sub"], "role": claims["role"]})
                return

            if path == "/api/dashboard":
                assets = db.fetchall("SELECT * FROM assets ORDER BY risk_score DESC")
                incidents = db.fetchall("SELECT * FROM correlated_incidents ORDER BY updated_at DESC")
                rules = db.fetchall(
                    "SELECT rule_id, title, severity, mitre_tactic, mitre_technique, hit_count, enabled FROM detection_rules"
                )
                events_count = (db.fetchone("SELECT COUNT(*) AS c FROM telemetry_events") or {}).get("c", 0)
                playbooks_count = (
                    db.fetchone("SELECT COUNT(*) AS c FROM soar_playbooks WHERE execution_status = 'EXECUTED'") or {}
                ).get("c", 0)
                ledger_status = verify_chain(db)
                paths = find_lateral_movement_paths(db, max_paths=5)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "kpis": {
                            "total_assets": len(assets),
                            "compromised_assets": sum(1 for a in assets if a["compromise_state"] == "COMPROMISED"),
                            "contained_assets": sum(1 for a in assets if a["compromise_state"] == "CONTAINED"),
                            "open_incidents": sum(1 for i in incidents if i["status"] in ("OPEN", "INVESTIGATING")),
                            "total_events": events_count,
                            "active_containments": playbooks_count,
                            "ledger_valid": ledger_status["valid"],
                            "ledger_entries": ledger_status["total_entries"],
                        },
                        "assets": assets,
                        "incidents": incidents,
                        "rules_summary": rules,
                        "top_attack_paths": paths,
                    },
                )
                return

            if path == "/api/graph":
                src = qs.get("source", [None])[0]
                assets = db.fetchall("SELECT * FROM assets ORDER BY criticality DESC")
                edges = db.fetchall("SELECT * FROM firewall_edges ORDER BY edge_id ASC")
                focus_src = src or next(
                    (a["asset_id"] for a in assets if a["compromise_state"] in ("COMPROMISED", "SUSPICIOUS")),
                    "AST-WS-014",
                )
                blast = compute_blast_radius(db, focus_src)
                paths = find_lateral_movement_paths(db, source_ids=[focus_src], max_paths=8)
                cuts = rank_mitigation_cuts(db, source_ids=[focus_src])[:6]
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "focus_source": focus_src,
                        "assets": assets,
                        "edges": edges,
                        "blast_radius": blast,
                        "attack_paths": paths,
                        "recommended_cuts": cuts,
                    },
                )
                return

            if path == "/api/incidents":
                rows = db.fetchall("SELECT * FROM correlated_incidents ORDER BY updated_at DESC")
                incidents: List[Dict[str, Any]] = []
                for item in rows:
                    item["mitre_techniques"] = json.loads(item["mitre_techniques_json"])
                    item["evidence_event_ids"] = json.loads(item["evidence_event_ids_json"])
                    item["recommended_cut_edges"] = json.loads(item["recommended_cut_edges_json"])
                    ev_ids = item["evidence_event_ids"][:20]
                    if ev_ids:
                        placeholders = ",".join("?" for _ in ev_ids)
                        item["evidence_events"] = db.fetchall(
                            f"""
                            SELECT event_id, ts_iso, event_type, src_asset_id, dst_asset_id, dst_port,
                                   domain_or_process, mitre_tactic, mitre_technique, severity,
                                   entropy_score, z_score
                            FROM telemetry_events
                            WHERE event_id IN ({placeholders})
                            ORDER BY ts_epoch ASC
                            """,
                            ev_ids,
                        )
                    else:
                        item["evidence_events"] = []
                    incidents.append(item)
                self._send_json(HTTPStatus.OK, {"incidents": incidents})
                return

            if path == "/api/telemetry":
                limit = min(200, max(10, int(qs.get("limit", ["80"])[0])))
                ev_type = qs.get("event_type", [None])[0]
                asset_id = qs.get("asset_id", [None])[0]
                clauses = []
                params: List[Any] = []
                if ev_type and ev_type != "ALL":
                    clauses.append("event_type = ?")
                    params.append(ev_type)
                if asset_id and asset_id != "ALL":
                    clauses.append("(src_asset_id = ? OR dst_asset_id = ?)")
                    params.extend([asset_id, asset_id])
                where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
                params.append(limit)
                rows = db.fetchall(
                    f"SELECT * FROM telemetry_events {where} ORDER BY ts_epoch DESC LIMIT ?",
                    params,
                )
                self._send_json(HTTPStatus.OK, {"events": rows})
                return

            if path == "/api/analytics":
                events = db.fetchall("SELECT * FROM telemetry_events ORDER BY ts_epoch ASC")
                rules = db.fetchall(
                    "SELECT mitre_tactic, mitre_technique, hit_count, severity FROM detection_rules"
                )
                analytics = analyze_asset_telemetry_anomalies(events)
                analytics["mitre_rules"] = rules
                self._send_json(HTTPStatus.OK, analytics)
                return

            if path == "/api/rules":
                rows = db.fetchall("SELECT * FROM detection_rules ORDER BY rule_id ASC")
                for r in rows:
                    r["rule_dsl"] = json.loads(r["rule_dsl_json"])
                self._send_json(HTTPStatus.OK, {"rules": rows})
                return

            if path == "/api/soar/playbooks":
                pbs = db.fetchall("SELECT * FROM soar_playbooks ORDER BY rowid DESC LIMIT 30")
                self._send_json(HTTPStatus.OK, {"playbooks": pbs})
                return

            if path == "/api/ledger":
                limit = min(200, max(10, int(qs.get("limit", ["80"])[0])))
                entries = db.fetchall(
                    "SELECT * FROM forensic_audit_chain ORDER BY seq_no DESC LIMIT ?",
                    (limit,),
                )
                verification = verify_chain(db)
                self._send_json(HTTPStatus.OK, {"entries": entries, "verification": verification})
                return

            if path == "/api/ledger/verify":
                self._send_json(HTTPStatus.OK, verify_chain(db))
                return

            if path == "/api/artifacts":
                files_data: List[Dict[str, str]] = []
                if os.path.isdir(self.ctx.artifacts_dir):
                    for fname in sorted(os.listdir(self.ctx.artifacts_dir)):
                        fpath = os.path.join(self.ctx.artifacts_dir, fname)
                        if os.path.isfile(fpath):
                            with open(fpath, "r", encoding="utf-8") as fh:
                                files_data.append({"filename": fname, "content": fh.read()})
                self._send_json(HTTPStatus.OK, {"artifacts": files_data})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def _route_post_api(self, path: str) -> None:
        db = self.ctx.db
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        try:
            if path == "/api/auth/login":
                username = str(body.get("username", "")).strip()
                password = str(body.get("password", ""))
                user = _RBAC_USERS.get(username)
                if not user or not hmac.compare_digest(_hash_password(password), user["pw_hash"]):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid username or password"})
                    return
                token = create_hmac_token(username, user["role"])
                append_ledger_entry(
                    db,
                    actor=username,
                    action="RBAC_LOGIN_SUCCESS",
                    entity_type="SESSION",
                    entity_id=username,
                    payload={"role": user["role"]},
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "token": token,
                        "username": username,
                        "role": user["role"],
                        "display_name": user["display_name"],
                    },
                )
                return

            if path == "/api/graph/simulate-cut":
                claims = self._authenticate()
                if claims is None:
                    return
                src = str(body.get("source_asset_id") or "AST-WS-014")
                blocked = [str(e) for e in body.get("blocked_edge_ids", [])]
                sim = simulate_edge_cut(db, edge_ids_to_block=blocked, source_asset_id=src)
                after_blast = compute_blast_radius(db, src, excluded_edge_ids=blocked)
                sim["after_reachable_assets"] = after_blast["reachable_asset_ids"]
                sim["after_crown_jewels_list"] = [
                    cj["asset_id"] for cj in after_blast["exposed_crown_jewels"]
                ]
                self._send_json(HTTPStatus.OK, sim)
                return

            if path == "/api/rules":
                claims = self._authenticate(("admin", "soc_analyst"))
                if claims is None:
                    return
                rule_id = str(body.get("rule_id", "")).strip()
                if not rule_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "rule_id is required"})
                    return
                dsl = body.get("rule_dsl")
                if isinstance(dsl, str):
                    dsl = json.loads(dsl)
                rule_type = str(body.get("rule_type", "SINGLE_EVENT")).upper()
                if rule_type in ("SINGLE_EVENT", "THRESHOLD"):
                    RuleCompiler.compile_node(dsl)

                now = _utc_iso()
                with db.transaction() as conn:
                    existing = conn.execute(
                        "SELECT rule_id FROM detection_rules WHERE rule_id = ?", (rule_id,)
                    ).fetchone()
                    if existing:
                        conn.execute(
                            """
                            UPDATE detection_rules
                            SET title = ?, description = ?, enabled = ?, severity = ?,
                                mitre_tactic = ?, mitre_technique = ?, rule_type = ?,
                                rule_dsl_json = ?, false_positive_notes = ?, updated_at = ?
                            WHERE rule_id = ?
                            """,
                            (
                                str(body["title"]),
                                str(body.get("description", "")),
                                1 if body.get("enabled", True) else 0,
                                str(body.get("severity", "HIGH")).upper(),
                                str(body.get("mitre_tactic", "Discovery")),
                                str(body.get("mitre_technique", "T1046")),
                                rule_type,
                                json.dumps(dsl, sort_keys=True),
                                str(body.get("false_positive_notes", "")),
                                now,
                                rule_id,
                            ),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT INTO detection_rules (
                                rule_id, title, description, enabled, severity,
                                mitre_tactic, mitre_technique, rule_type, rule_dsl_json,
                                hit_count, false_positive_notes, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                            """,
                            (
                                rule_id,
                                str(body["title"]),
                                str(body.get("description", "")),
                                1 if body.get("enabled", True) else 0,
                                str(body.get("severity", "HIGH")).upper(),
                                str(body.get("mitre_tactic", "Discovery")),
                                str(body.get("mitre_technique", "T1046")),
                                rule_type,
                                json.dumps(dsl, sort_keys=True),
                                str(body.get("false_positive_notes", "")),
                                now,
                            ),
                        )
                append_ledger_entry(
                    db,
                    actor=claims["sub"],
                    action="DETECTION_RULE_SAVED",
                    entity_type="RULE",
                    entity_id=rule_id,
                    payload={"title": body["title"], "rule_type": rule_type},
                )
                self._send_json(HTTPStatus.OK, {"saved": True, "rule_id": rule_id})
                return

            if path == "/api/rules/test":
                claims = self._authenticate()
                if claims is None:
                    return
                dsl = body.get("rule_dsl")
                if isinstance(dsl, str):
                    dsl = json.loads(dsl)
                rule_obj = {
                    "rule_id": str(body.get("rule_id", "TEST-RULE")),
                    "title": str(body.get("title", "Dry-Run Detection Test")),
                    "severity": str(body.get("severity", "HIGH")),
                    "mitre_tactic": str(body.get("mitre_tactic", "Discovery")),
                    "mitre_technique": str(body.get("mitre_technique", "T1046")),
                    "rule_type": str(body.get("rule_type", "SINGLE_EVENT")),
                    "dsl": dsl,
                }
                events = db.fetchall("SELECT * FROM telemetry_events ORDER BY ts_epoch ASC")
                res = RuleCompiler.test_rule_against_events(rule_obj, events)
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/correlate":
                claims = self._authenticate(("admin", "soc_analyst"))
                if claims is None:
                    return
                result = StatefulCorrelator(db).correlate(actor=claims["sub"])
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/sim/run":
                claims = self._authenticate(("admin", "soc_analyst"))
                if claims is None:
                    return
                scenario = str(body.get("scenario", "FULL_APT_KILLCHAIN")).upper()
                res = run_adversary_simulation(db, scenario=scenario, actor=claims["sub"])
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/soar/propose":
                claims = self._authenticate(("admin", "soc_analyst"))
                if claims is None:
                    return
                action_type = str(body.get("action_type", "CISCO_ACL_BLOCK")).upper()
                asset_id = body.get("target_asset_id") or body.get("asset_id") or "AST-WS-014"
                edge_id = body.get("target_edge_id") or body.get("edge_id")
                incident_id = body.get("incident_id")
                pb = propose_containment_playbook(
                    db,
                    incident_id=incident_id,
                    edge_id=edge_id,
                    asset_id=str(asset_id),
                    action_type=action_type,
                    actor=claims["sub"],
                )
                self._send_json(HTTPStatus.OK, pb)
                return

            if path == "/api/soar/execute":
                claims = self._authenticate(("admin",))
                if claims is None:
                    return
                playbook_id = str(body.get("playbook_id", ""))
                pb = execute_playbook(db, playbook_id=playbook_id, actor=claims["sub"])
                self._send_json(HTTPStatus.OK, pb)
                return

            if path == "/api/soar/rollback":
                claims = self._authenticate(("admin",))
                if claims is None:
                    return
                playbook_id = str(body.get("playbook_id", ""))
                pb = rollback_playbook(db, playbook_id=playbook_id, actor=claims["sub"])
                self._send_json(HTTPStatus.OK, pb)
                return

            if path == "/api/ledger/tamper-test":
                claims = self._authenticate(("admin",))
                if claims is None:
                    return
                proof = run_tamper_simulation_check(db)
                self._send_json(HTTPStatus.OK, proof)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _handle_sse_stream(self, claims: Dict[str, Any]) -> None:
        """Push periodic telemetry & incident snapshots over Server-Sent Events."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        db = self.ctx.db
        try:
            for _ in range(12):
                ev_count = (db.fetchone("SELECT COUNT(*) AS c FROM telemetry_events") or {}).get("c", 0)
                inc_count = (
                    db.fetchone(
                        "SELECT COUNT(*) AS c FROM correlated_incidents WHERE status IN ('OPEN','INVESTIGATING')"
                    )
                    or {}
                ).get("c", 0)
                latest = db.fetchone(
                    "SELECT event_id, ts_iso, event_type, src_asset_id, severity FROM telemetry_events ORDER BY ts_epoch DESC LIMIT 1"
                )
                payload = {
                    "ts": _utc_iso(),
                    "events_total": ev_count,
                    "open_incidents": inc_count,
                    "latest_event": latest,
                    "viewer": claims["sub"],
                }
                chunk = f"event: telemetry_tick\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
                time.sleep(5.0)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _serve_static(self, req_path: str) -> None:
        clean_path = "/" if req_path in ("", "/") else req_path
        if clean_path == "/":
            clean_path = "/index.html"
        rel = clean_path.lstrip("/")
        full_path = os.path.abspath(os.path.join(self.ctx.web_dir, rel))
        if not full_path.startswith(os.path.abspath(self.ctx.web_dir)):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden path"})
            return
        if not os.path.isfile(full_path):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found"})
            return

        mime, _ = mimetypes.guess_type(full_path)
        if full_path.endswith(".js"):
            mime = "application/javascript; charset=utf-8"
        elif full_path.endswith(".css"):
            mime = "text/css; charset=utf-8"
        elif full_path.endswith(".html"):
            mime = "text/html; charset=utf-8"
        else:
            mime = mime or "application/octet-stream"

        with open(full_path, "rb") as fh:
            content = fh.read()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)


def create_server(host: str, port: int, db: DatabaseManager, base_dir: str) -> ThreadingHTTPServer:
    """Create and configure the multi-threaded AegisCore HTTP server."""
    ThreadingHTTPServer.allow_reuse_address = True
    httpd = ThreadingHTTPServer((host, port), AegisRequestHandler)
    httpd.daemon_threads = True
    httpd.aegis_ctx = AegisServerContext(db=db, base_dir=base_dir)  # type: ignore[attr-defined]
    return httpd
