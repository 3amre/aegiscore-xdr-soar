"""AegisCore XDR & SOAR core detection, graph, and response engines.

All modules strictly rely on the Python 3 standard library.
"""

__version__ = "1.0.0"
__product__ = "AegisCore XDR & SOAR"

from .analytics_math import (
    EWMATracker,
    analyze_asset_telemetry_anomalies,
    compute_ewma_series,
    dns_tunnel_risk,
    normalized_entropy,
    score_beacon_periodicity,
    shannon_entropy,
)
from .attack_graph import (
    compute_blast_radius,
    find_lateral_movement_paths,
    rank_mitigation_cuts,
    simulate_edge_cut,
)
from .audit_ledger import append_ledger_entry, verify_chain
from .db import DatabaseManager
from .rule_engine import RuleCompiler, StatefulCorrelator
from .soar_responder import (
    execute_playbook,
    propose_containment_playbook,
    rollback_playbook,
)

__all__ = [
    "__version__",
    "__product__",
    "DatabaseManager",
    "EWMATracker",
    "RuleCompiler",
    "StatefulCorrelator",
    "analyze_asset_telemetry_anomalies",
    "append_ledger_entry",
    "compute_blast_radius",
    "compute_ewma_series",
    "dns_tunnel_risk",
    "execute_playbook",
    "find_lateral_movement_paths",
    "normalized_entropy",
    "propose_containment_playbook",
    "rank_mitigation_cuts",
    "rollback_playbook",
    "score_beacon_periodicity",
    "shannon_entropy",
    "simulate_edge_cut",
    "verify_chain",
]
