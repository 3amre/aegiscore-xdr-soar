# AegisCore XDR & SOAR

**AegisCore XDR & SOAR** is a zero-dependency, enterprise-grade Extended Detection & Response, Network Microsegmentation, and Threat Analytics platform built entirely with the **Python 3 Standard Library** and **Vanilla HTML5 / CSS3 / ES6+**.

It combines **SOC Detection Engineering**, **CCNP-level Network Microsegmentation (VRF-Lite, 802.1Q, Extended ACLs, NetFlow)**, **Graph Theory (Dijkstra & Edmonds-Karp Min-Cut)**, **Statistical Anomaly Detection**, and **Tamper-Evident Cryptographic Forensics** into a single self-contained platform.

---

## 1. Quick Start (1 Command)

```bash
python run_aegiscore.py
```

Then open **http://127.0.0.1:8095** in any modern browser.

### Built-In RBAC Accounts (HMAC-SHA256 Bearer Tokens + PBKDF2)
| Username | Password | Role | Capabilities |
| :--- | :--- | :--- | :--- |
| `admin` | `AegisAdmin!2026` | `admin` | Full SOAR Execute/Rollback, Rule Save, APT Sim, Tamper Probe |
| `analyst` | `AegisSoc!2026` | `soc_analyst` | Triage, Attack-Graph Cut Simulation, Rule Dry-Run, Playbook Proposal |
| `auditor` | `AegisAudit!2026` | `auditor` | Read-only SOC inspection & SHA-256 Forensic Ledger verification |

Optional CLI flags:
```bash
python run_aegiscore.py --host 127.0.0.1 --port 8095 --reset-db
```

---

## 2. System Architecture

```text
+-----------------------------------------------------------------------------+
|  Vanilla ES6+ Command Center (web/)                                         |
|  [Attack Graph SVG] [Incidents & Telemetry] [EWMA & MITRE] [DSL] [SOAR/SHA] |
+--------------------------------------+--------------------------------------+
                                       | REST JSON + SSE (/api/stream)
                                       v
+-----------------------------------------------------------------------------+
|  ThreadingHTTPServer + RBAC HMAC-SHA256 Auth (server.py)                    |
+--------+--------------------+---------------------+-------------------------+
         |                    |                     |
         v                    v                     v
+----------------+   +------------------+   +---------------------------------+
| Rule Engine    |   | Analytics Math   |   | Attack Graph & SOAR Responder   |
| - JSON DSL AST |   | - Shannon H(X)   |   | - Dijkstra Risk-Weighted Paths  |
| - Sliding Win  |   | - EWMA + Z-Score |   | - BFS Blast Radius              |
| - Pivot Chain  |   | - C2 Beacon CV   |   | - Edmonds-Karp Min-Cut Ranking  |
+--------+-------+   +--------+---------+   | - Cisco IOS-XE / nftables Diffs |
         |                    |             +----------------+----------------+
         +--------------------+------------------------------+
                              |
                              v
+-----------------------------------------------------------------------------+
|  Thread-Safe SQLite WAL Store (core/db.py) + SHA-256 Chain (audit_ledger.py)|
+-----------------------------------------------------------------------------+
```

---

## 3. Mathematical & Algorithmic Foundations

### A. Shannon Entropy & DNS Tunneling Risk (`core/analytics_math.py`)
For a subdomain payload $X$ of length $N$ with character probabilities $p(c_i) = f(c_i)/N$:
$$H(X) = -\sum_{i=1}^{k} p(c_i)\log_2 p(c_i), \qquad H_{\text{norm}}(X) = \frac{H(X)}{\log_2(\min(N, 64))}$$
High-entropy DNS tunneling payloads ($H(X) \ge 3.55$ bits/char and length $\ge 18$) are separated from normal domains (typically $2.4\text{--}3.2$ bits/char) by scoring entropy alongside digit/consonant ratios.

### B. EWMA Baseline Drift & Z-Score Spike Detection (`core/analytics_math.py`)
To avoid false positives from static byte thresholds, outbound telemetry volume $x_t$ is evaluated against prior-step EWMA parameters ($\alpha = 0.25$):
$$z_t = \frac{x_t - \mu_{t-1}}{\max(\sqrt{\sigma_{t-1}^2}, \epsilon)}, \qquad \mu_t = \alpha x_t + (1-\alpha)\mu_{t-1}, \qquad \sigma_t^2 = \alpha(x_t - \mu_{t-1})^2 + (1-\alpha)\sigma_{t-1}^2$$
Scoring $x_t$ *before* updating $\mu_t$ prevents sudden exfiltration spikes from immediately masking themselves.

### C. C2 Periodic Beacon Jitter Scoring (`core/analytics_math.py`)
Given sorted connection timestamps $t_1 < \dots < t_n$ and inter-arrival intervals $\Delta_i = t_{i+1} - t_i$:
$$\text{CV} = \frac{s_\Delta}{\bar{\Delta}}, \qquad \text{BeaconScore} = 100 \cdot \exp(-3.5 \cdot \text{CV}) \cdot \min\left(1.0, \frac{n}{8}\right)$$
Robotic C2 heartbeats ($60\text{s} \pm 4\%$ jitter) produce $\text{CV} \approx 0.03$ and scores $> 85$, while human browsing ($\text{CV} > 0.8$) drops below $6$.

### D. Risk-Weighted Dijkstra & Edmonds-Karp Min-Cut (`core/attack_graph.py`)
Directed L3/L4 ACL edges are weighted by intrinsic exposure, target criticality discount, and high-risk lateral protocol multipliers (`445`, `5985`, `3389`, `22`).
- **Dijkstra** finds lowest-friction lateral paths to Crown Jewels (`criticality >= 9`).
- **BFS** computes Blast Radius (% of total enterprise criticality reachable from a compromised node).
- **Edmonds-Karp Max-Flow / Min-Cut** identifies minimum choke edges separating compromised sources from Crown Jewels, ranked by **Blast-Radius Reduction per Operational Disruption Cost**.

### E. Tamper-Evident SHA-256 Forensic Chain (`core/audit_ledger.py`)
Every incident correlation, rule update, login, and SOAR action appends an immutable ledger row:
$$\text{entry\_hash}_n = \text{SHA256}\big(n \;\|\; \text{ts\_iso} \;\|\; \text{actor} \;\|\; \text{action} \;\|\; \text{SHA256}(\text{canonical\_json}) \;\|\; \text{entry\_hash}_{n-1}\big)$$

---

## 4. Engineering Trade-Offs

1. **Zero-Dependency Standard Library vs. Frameworks (FastAPI/React/NetworkX)**:
   - *Trade-off*: Building `ThreadingHTTPServer`, PBKDF2/HMAC auth, Dijkstra/Edmonds-Karp, and custom SVG charts manually requires strict discipline in edge-case handling, but guarantees **zero supply-chain CVEs, instant offline deployment, and 100% deterministic execution** in air-gapped SOC environments.
2. **SQLite WAL + Serialized Write Lock vs. External Postgres/ClickHouse**:
   - *Trade-off*: SQLite WAL handles concurrent reads cleanly across HTTP/SSE threads while an `RLock` serializes writes to eliminate `SQLITE_BUSY`. For $>50\text{k}$ EPS production scale, ingestion would shard into Kafka + ClickHouse while keeping the identical correlation & graph interfaces.
3. **Rule-based Stateful Pivot Correlation vs. Unsupervised Black-Box ML**:
   - *Trade-off*: Pairing interpretable Detection-as-Code DSL rules with statistical EWMA/Entropy/CV signals delivers explainable alerts mapped directly to MITRE ATT&CK techniques and actionable ACL cuts.
