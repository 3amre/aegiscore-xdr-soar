"""Statistical & information-theoretic anomaly detection engine.

Implements:
1. Shannon Entropy & Normalized Entropy for DGA / DNS tunneling / obfuscated CLI detection.
2. Exponentially Weighted Moving Average (EWMA) baseline drift & Z-score spike detection.
3. Coefficient of Variation (CV) C2 beacon periodicity scoring on inter-arrival times.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

_VOWELS = frozenset("aeiouAEIOU")


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy H(X) in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def normalized_entropy(text: str) -> float:
    """Normalize Shannon entropy to [0.0, 1.0] against max possible entropy for len(text)."""
    if not text or len(text) <= 1:
        return 0.0
    max_bits = math.log2(min(len(text), 64))
    if max_bits <= 0.0:
        return 0.0
    return round(min(1.0, shannon_entropy(text) / max_bits), 4)


def extract_dns_subdomain_label(domain: str) -> str:
    """Extract the leftmost/payload subdomain portion excluding apex + TLD."""
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return ""
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) <= 2:
        return parts[0]
    # Combine all subdomain labels except the registrable domain + TLD
    return "".join(parts[:-2])


def dns_tunnel_risk(domain: str) -> Dict[str, Any]:
    """Score a DNS query name for DGA or data-exfiltration tunneling behavior."""
    payload = extract_dns_subdomain_label(domain)
    if not payload:
        return {
            "domain": domain,
            "payload": "",
            "entropy": 0.0,
            "norm_entropy": 0.0,
            "label_len": 0,
            "digit_ratio": 0.0,
            "consonant_ratio": 0.0,
            "tunnel_risk_score": 0.0,
            "is_suspicious": False,
        }

    entropy = shannon_entropy(payload)
    norm_ent = normalized_entropy(payload)
    label_len = len(payload)
    digits = sum(1 for ch in payload if ch.isdigit())
    alpha = [ch for ch in payload if ch.isalpha()]
    consonants = sum(1 for ch in alpha if ch not in _VOWELS)

    digit_ratio = round(digits / label_len, 4)
    consonant_ratio = round(consonants / max(1, len(alpha)), 4)

    # Composite risk model: high entropy + long encoded subdomain + non-natural character mix
    entropy_component = max(0.0, (entropy - 2.6) / 2.2) * 50.0
    length_component = min(1.0, label_len / 36.0) * 30.0
    lexical_component = min(1.0, (digit_ratio * 0.7 + max(0.0, consonant_ratio - 0.6) * 0.8)) * 20.0
    risk_score = round(min(100.0, entropy_component + length_component + lexical_component), 2)

    return {
        "domain": domain,
        "payload": payload,
        "entropy": entropy,
        "norm_entropy": norm_ent,
        "label_len": label_len,
        "digit_ratio": digit_ratio,
        "consonant_ratio": consonant_ratio,
        "tunnel_risk_score": risk_score,
        "is_suspicious": bool((entropy >= 3.55 and label_len >= 18) or risk_score >= 65.0),
    }


class EWMATracker:
    """Streaming Exponentially Weighted Moving Average & variance estimator.

    Uses prior-step mean and variance (mu_{t-1}, var_{t-1}) to compute z_t
    before folding x_t into the running baseline so a sudden exfiltration
    spike does not immediately mask itself.
    """

    def __init__(self, alpha: float = 0.25, epsilon: float = 1024.0, warmup: int = 3) -> None:
        if not 0.0 < alpha < 1.0:
            raise ValueError("alpha must be strictly between 0 and 1")
        self.alpha = alpha
        self.epsilon = epsilon
        self.warmup = warmup
        self.count = 0
        self.mean: Optional[float] = None
        self.variance: float = 0.0

    def update(self, value: float) -> Dict[str, float]:
        """Score `value` against the current baseline, then update EWMA state."""
        val = float(value)
        if self.mean is None:
            self.mean = val
            self.variance = max(self.epsilon ** 2, (val * 0.15) ** 2)
            self.count = 1
            return {
                "value": round(val, 2),
                "ewma": round(self.mean, 2),
                "std_dev": round(math.sqrt(self.variance), 2),
                "z_score": 0.0,
            }

        prior_mean = self.mean
        prior_std = max(math.sqrt(self.variance), self.epsilon)
        z_score = 0.0 if self.count < self.warmup else (val - prior_mean) / prior_std

        diff = val - prior_mean
        self.mean = self.alpha * val + (1.0 - self.alpha) * prior_mean
        # Update variance with bounded weight to preserve sensitivity after warmup
        self.variance = self.alpha * (diff * diff) + (1.0 - self.alpha) * self.variance
        self.count += 1

        return {
            "value": round(val, 2),
            "ewma": round(self.mean, 2),
            "std_dev": round(math.sqrt(self.variance), 2),
            "z_score": round(z_score, 3),
        }


def compute_ewma_series(
    points: Sequence[Tuple[str, float]],
    alpha: float = 0.25,
    z_threshold: float = 3.0,
    epsilon: float = 1500.0,
) -> List[Dict[str, Any]]:
    """Compute a full EWMA baseline + upper/lower 3-sigma bands over (label, value) pairs."""
    tracker = EWMATracker(alpha=alpha, epsilon=epsilon, warmup=3)
    series: List[Dict[str, Any]] = []
    for label, raw_val in points:
        stats = tracker.update(raw_val)
        upper_band = round(stats["ewma"] + z_threshold * stats["std_dev"], 2)
        lower_band = round(max(0.0, stats["ewma"] - z_threshold * stats["std_dev"]), 2)
        series.append(
            {
                "label": label,
                "value": stats["value"],
                "ewma": stats["ewma"],
                "std_dev": stats["std_dev"],
                "upper_band": upper_band,
                "lower_band": lower_band,
                "z_score": stats["z_score"],
                "is_anomaly": abs(stats["z_score"]) >= z_threshold,
            }
        )
    return series


def score_beacon_periodicity(timestamps: Sequence[float]) -> Dict[str, Any]:
    """Detect periodic C2 heartbeats using inter-arrival Coefficient of Variation (CV).

    Low CV (tightly clustered sleep intervals + minor jitter) produces a high
    beacon score near 100, while human interactive traffic exhibits high CV.
    """
    sorted_ts = sorted(float(t) for t in timestamps)
    if len(sorted_ts) < 4:
        return {
            "sample_count": len(sorted_ts),
            "mean_interval_sec": 0.0,
            "median_interval_sec": 0.0,
            "std_dev_sec": 0.0,
            "cv": 1.0,
            "beacon_score": 0.0,
            "classification": "INSUFFICIENT_DATA",
        }

    deltas = [sorted_ts[i + 1] - sorted_ts[i] for i in range(len(sorted_ts) - 1)]
    # Ignore sub-second duplicate bursts when modeling C2 sleep cadence
    positive_deltas = [d for d in deltas if d > 0.05]
    if len(positive_deltas) < 3:
        return {
            "sample_count": len(sorted_ts),
            "mean_interval_sec": 0.0,
            "median_interval_sec": 0.0,
            "std_dev_sec": 0.0,
            "cv": 1.0,
            "beacon_score": 0.0,
            "classification": "INSUFFICIENT_DATA",
        }

    mean_delta = statistics.mean(positive_deltas)
    median_delta = statistics.median(positive_deltas)
    std_delta = statistics.stdev(positive_deltas) if len(positive_deltas) >= 2 else 0.0
    cv = std_delta / mean_delta if mean_delta > 0 else 1.0

    # Confidence ramp reaches 1.0 once >= 8 periodic check-ins are observed
    sample_factor = min(1.0, len(sorted_ts) / 8.0)
    beacon_score = round(100.0 * math.exp(-3.5 * cv) * sample_factor, 2)

    if beacon_score >= 60.0 and mean_delta >= 5.0:
        classification = "PERIODIC_C2_BEACON"
    elif beacon_score >= 35.0:
        classification = "SUSPECT_AUTOMATION"
    else:
        classification = "INTERACTIVE_OR_NOISY"

    return {
        "sample_count": len(sorted_ts),
        "mean_interval_sec": round(mean_delta, 2),
        "median_interval_sec": round(median_delta, 2),
        "std_dev_sec": round(std_delta, 2),
        "cv": round(cv, 4),
        "beacon_score": beacon_score,
        "classification": classification,
    }


def analyze_asset_telemetry_anomalies(events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Run statistical analytics across telemetry events for API & dashboard rendering."""
    ordered = sorted(events, key=lambda e: float(e.get("ts_epoch", 0.0)))

    # 1. DNS / process entropy rankings
    dns_findings: List[Dict[str, Any]] = []
    seen_domains = set()
    for ev in ordered:
        if ev.get("event_type") == "DNS_QUERY":
            domain = str(ev.get("domain_or_process") or "")
            if domain and domain not in seen_domains:
                seen_domains.add(domain)
                risk = dns_tunnel_risk(domain)
                risk["src_asset_id"] = ev.get("src_asset_id")
                risk["ts_iso"] = ev.get("ts_iso")
                dns_findings.append(risk)
    dns_findings.sort(key=lambda r: r["tunnel_risk_score"], reverse=True)

    # 2. C2 beacon detection grouped by (src_asset_id, dst_ip, dst_port)
    flow_groups: Dict[Tuple[str, str, int], List[float]] = defaultdict(list)
    for ev in ordered:
        if ev.get("event_type") in ("NETFLOW", "HTTP_EGRESS", "DNS_QUERY"):
            key = (
                str(ev.get("src_asset_id") or ev.get("src_ip") or "UNKNOWN"),
                str(ev.get("dst_ip") or "0.0.0.0"),
                int(ev.get("dst_port") or 0),
            )
            flow_groups[key].append(float(ev.get("ts_epoch", 0.0)))

    beacon_candidates: List[Dict[str, Any]] = []
    for (src_id, dst_ip, dst_port), ts_list in flow_groups.items():
        if len(ts_list) >= 4:
            stats = score_beacon_periodicity(ts_list)
            beacon_candidates.append(
                {
                    "src_asset_id": src_id,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    **stats,
                }
            )
    beacon_candidates.sort(key=lambda b: b["beacon_score"], reverse=True)

    # 3. EWMA egress volume series (bucketed in 60-second windows)
    buckets: Dict[int, float] = defaultdict(float)
    for ev in ordered:
        ts = float(ev.get("ts_epoch", 0.0))
        bucket_idx = int(ts // 60) * 60
        buckets[bucket_idx] += float(ev.get("bytes_out", 0))

    sorted_buckets = sorted(buckets.items())
    ewma_points: List[Tuple[str, float]] = []
    for bucket_ts, total_bytes in sorted_buckets[-30:]:
        # Format HH:MM in UTC from epoch without external deps
        from datetime import datetime, timezone

        label = datetime.fromtimestamp(bucket_ts, tz=timezone.utc).strftime("%H:%M")
        ewma_points.append((label, total_bytes))

    ewma_series = compute_ewma_series(ewma_points, alpha=0.25, z_threshold=2.8, epsilon=4096.0)

    return {
        "dns_entropy_findings": dns_findings[:12],
        "beacon_candidates": beacon_candidates[:10],
        "ewma_egress_series": ewma_series,
    }
