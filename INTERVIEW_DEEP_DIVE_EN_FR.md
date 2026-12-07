# AegisCore XDR & SOAR — Interview Deep Dive (EN / FR)

---

## 1. System Design Walkthrough (English)

### How Telemetry Flows End-to-End
1. **Ingestion & Enrichment**: Raw NetFlow, DNS, Kerberos/NTLM, Process, and SMB/WinRM events are normalized into `telemetry_events` (`core/db.py`). During ingestion, `core/analytics_math.py` enriches payloads with Shannon entropy $H(X)$ and EWMA $z$-scores.
2. **Detection-as-Code Compilation**: `RuleCompiler` (`core/rule_engine.py`) compiles JSON DSL ASTs (`all`/`any`/`not`, `regex`, `cidr_match`, `THRESHOLD` sliding windows) into Python predicates. Analysts can dry-run edited rules against live SQLite history before saving.
3. **Stateful Cross-Asset Kill-Chain Correlation**: `StatefulCorrelator` links alerts sharing either pivot asset lineage (`A -> B -> C`) or identity (`username`) within a 1800-second window across 4 kill-chain stages (`RECON -> CREDENTIAL_ACCESS -> LATERAL_MOVEMENT -> EXFILTRATION`).
4. **Graph-Driven Containment (Dijkstra + Edmonds-Karp)**: Once an asset is flagged `SUSPICIOUS` or `COMPROMISED`, `core/attack_graph.py` calculates the lowest-cost lateral paths to Tier-0 / Crown Jewels, computes the BFS blast radius, and runs Edmonds-Karp min-cut to rank the exact ACL edges that isolate Crown Jewels with minimum business disruption.
5. **SOAR Diff & Cryptographic Audit**: `core/soar_responder.py` renders Cisco IOS-XE Extended ACLs, Linux `nftables`, and unified `difflib` diffs. Every state transition (login, correlation, rule edit, SOAR execution/rollback) is chained into `forensic_audit_chain` via SHA-256.

---

## 2. False-Positive Tuning Guide

| Signal / Rule | Common Enterprise False Positive | How AegisCore Tunes It |
| :--- | :--- | :--- |
| **EWMA Egress (`AEGIS-106`)** | Nightly PostgreSQL / VM backups (`AST-BACKUP-01`) | Exclude authorized backup destination + use EWMA baseline ($\alpha=0.25$) rather than fixed byte thresholds. |
| **DNS Entropy (`AEGIS-101`)** | CDN hashed subdomains (CloudFront, Akamai) | Require both $H(X) \ge 3.55$ AND subdomain length $\ge 18$, plus consonant/digit ratio scoring. |
| **Kerberoasting (`AEGIS-103`)** | Single legitimate `RC4_HMAC` service ticket | Use a `THRESHOLD` sliding window ($\ge 3$ `RC4_HMAC` TGS requests within 240s per source). |
| **C2 Beaconing** | SaaS telemetry / NTP polling | Require $\text{CV} = s_\Delta / \bar{\Delta} \le 0.15$, sample ramp $n \ge 8$, and mean interval $\ge 5\text{s}$. |
| **Port Scan (`AEGIS-102`)** | Authorized vulnerability scanners | Whitelist SOC Management VLAN (`VLAN 50`) and require small SYN/probe byte payloads (`bytes_out <= 2048`). |

---

## 3. 4-Minute Technical Pitch (English)

> **"AegisCore XDR & SOAR is an enterprise detection, attack-graph, and automated network containment platform that I built from scratch using only the Python 3 standard library and vanilla ES6+ JavaScript—zero external dependencies.**
>
> **Why build this?** Most junior security projects are simple CRUD alert tables. Real SOC engineering sits at the intersection of **statistical detection**, **multi-stage correlation**, and **CCNP-level network segmentation**.
>
> **On the detection side**, I implemented a Sigma-inspired Detection-as-Code JSON DSL compiler paired with a sliding-window stateful correlator that tracks an attacker across lateral pivots—from encoded PowerShell and Kerberoasting (`T1558.003`) on a finance workstation, through an admin bastion via WinRM/SSH (`T1021`), all the way to high-entropy DNS tunneling (`T1048.003`) and exfiltration from a Crown-Jewel PostgreSQL database. To avoid static-threshold false positives, the analytics engine uses **Shannon Entropy**, **EWMA Z-score baseline drift**, and **Coefficient of Variation (CV)** periodicity scoring to catch low-jitter C2 beacons.
>
> **On the network & SOAR side**, the platform models an enterprise multi-VLAN/VRF topology as a weighted directed graph. When a host is compromised, it runs **risk-weighted Dijkstra** to expose the attacker's shortest path to Tier-0 assets, **BFS** to quantify blast radius, and **Edmonds-Karp Max-Flow / Min-Cut** to rank which firewall ACL edges isolate Crown Jewels with minimal operational disruption. Analysts can simulate cutting an edge in the interactive SVG topology, then generate and execute reversible **Cisco IOS-XE Extended ACL**, **VLAN 99 quarantine**, and **Linux `nftables`** playbooks with full unified diffs.
>
> **Finally**, every correlation, rule change, and containment action is written to an append-only **SHA-256 hash-chained forensic ledger** with deterministic tamper verification."

---

## 4. Pitch Technique de 4 Minutes (Français — Recruteurs & Jurys)

> **"AegisCore XDR & SOAR est une plateforme complète de détection d'intrusions, d'analyse de graphe d'attaque et de microsegmentation réseau automatisée, développée entièrement sans dépendances externes — uniquement avec la bibliothèque standard Python 3 côté backend et du JavaScript ES6+ Vanilla côté frontend.**
>
> **L'objectif technique** était de réunir dans un seul outil les compétences d'un ingénieur **SOC / Detection Engineering** et d'un ingénieur **Réseaux CCNP**.
>
> **Côté détection**, j'ai conçu un compilateur de règles *Detection-as-Code* en DSL JSON (opérateurs logiques, regex, CIDR, fenêtres glissantes) couplé à un corrélateur multi-étapes capable de relier un attaquant à travers ses pivots latéraux : exécution PowerShell obfusquée, *Kerberoasting* (`T1558.003`), pivot WinRM/SSH vers le bastion puis la base critique, et exfiltration. Pour réduire les faux positifs, le moteur mathématique combine **l'entropie de Shannon** (tunnels DNS), une **baseline adaptative EWMA avec Z-score**, et le **Coefficient de Variation (CV)** sur les intervalles pour repérer les balises C2 périodiques.
>
> **Côté réseau et réponse SOAR**, la topologie multi-VLAN / VRF-Lite est modélisée en graphe orienté pondéré. L'algorithme de **Dijkstra** calcule les chemins d'attaque les plus probables vers les *Crown Jewels*, un **BFS** mesure le *Blast Radius*, et **Edmonds-Karp (Min-Cut)** classe les règles ACL à bloquer en priorité. L'analyste peut simuler une coupure directement sur le graphe SVG, puis générer et appliquer des **Extended ACL Cisco IOS-XE**, une mise en **VLAN 99 de quarantaine**, ou des règles **Linux `nftables`** avec prévisualisation du diff unifié et rollback.
>
> **Enfin**, chaque action critique est scellée dans un **registre forensique chaîné en SHA-256**, garantissant l'intégrité cryptographique des preuves."
