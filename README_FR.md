# AegisCore XDR & SOAR — Documentation Technique (FR)

**AegisCore XDR & SOAR** est une plateforme d'entreprise de détection et réponse étendue (**XDR**), de **microsegmentation réseau (niveau CCNP)** et d'**automatisation SOAR**, conçue **sans aucune dépendance externe** (100 % bibliothèque standard Python 3 + Frontend Vanilla HTML5 / CSS3 / ES6+).

Ce projet démontre une maîtrise conjointe en **Cybersécurité défensive (SOC / Detection Engineering)**, **Réseaux d'entreprise (Cisco IOS-XE, VRF-Lite, 802.1Q, NetFlow, nftables)**, **Algorithmique de graphes**, **Analytique statistique**, et **Architecture Full-Stack**.

---

## 1. Lancement Rapide (1 Commande)

```bash
python run_aegiscore.py
```

Accès au Centre de Commandement SOC : **http://127.0.0.1:8095**

### Comptes RBAC intégrés (Jetons signés HMAC-SHA256 + PBKDF2)
| Identifiant | Mot de passe | Rôle | Privilèges |
| :--- | :--- | :--- | :--- |
| `admin` | `AegisAdmin!2026` | `admin` | Exécution/Rollback SOAR, édition de règles, simulation APT, test d'intégrité |
| `analyst` | `AegisSoc!2026` | `soc_analyst` | Investigation SOC, simulation de coupure ACL, test de règles DSL, proposition SOAR |
| `auditor` | `AegisAudit!2026` | `auditor` | Consultation en lecture seule et vérification cryptographique du registre SHA-256 |

---

## 2. Architecture & Modules Clés

- **`core/db.py`** : Gestionnaire SQLite thread-safe en mode **WAL** (`Write-Ahead Logging`) avec verrouillage des écritures (`RLock`), modélisant 5 VLANs segmentés (`VLAN 10 Corp`, `VLAN 20 DMZ`, `VLAN 30 Core/Identity`, `VLAN 40 Crown-Jewel Data`, `VLAN 50 SOC`, `VLAN 99 Quarantaine`).
- **`core/analytics_math.py`** : Moteur statistique :
  - **Entropie de Shannon** $H(X)$ pour détecter l'exfiltration par tunnel DNS et les domaines DGA.
  - **Moyenne mobile exponentielle (EWMA) & Z-Score** pour détecter les pics de volume sortant sans seuils statiques rigides.
  - **Coefficient de Variation (CV)** sur les intervalles inter-arrivées pour isoler les balises C2 périodiques (beaconing).
- **`core/rule_engine.py`** : Compilateur **Detection-as-Code** (DSL JSON inspiré de Sigma : opérateurs booléens, regex, CIDR via `ipaddress`, fenêtres temporelles) et **corrélateur multi-étapes** (`RECON -> CREDENTIAL_ACCESS -> LATERAL_MOVEMENT -> EXFILTRATION`) reliant les pivots entre machines.
- **`core/attack_graph.py`** : Moteur de graphe orienté pondéré :
  - **Plus court chemin de Dijkstra** pondéré par le risque protocolaire (`445/SMB`, `5985/WinRM`, `22/SSH`) vers les actifs critiques (*Crown Jewels*).
  - **Calcul du rayon d'impact (Blast Radius)** par parcours en largeur (BFS).
  - **Coupe minimale d'Edmonds-Karp (Max-Flow / Min-Cut)** pour recommander les règles ACL offrant la meilleure réduction de risque pour un impact métier minimal.
- **`core/soar_responder.py`** : Générateur de remédiation produisant des **Extended ACL Cisco IOS-XE**, des règles **VLAN 99 de quarantaine**, du **nftables/ufw Linux**, et des **diffs unifiés (`difflib`)** avec support complet du **Rollback**.
- **`core/audit_ledger.py`** : Registre forensique inviolable par **chaînage cryptographique SHA-256** (`entry_hash = SHA256(seq | ts | actor | action | payload_hash | prev_hash)`).

---

## 3. Valeur Ajoutée pour les Équipes SOC & Réseau (Maroc / Francophonie)

1. **Pont concret entre Réseau (CCNP) et SOC (Blue Team)** : Au lieu de simplement afficher des alertes, AegisCore calcule quel pare-feu ou SVI couper (`ACL-VLAN10-TO-VLAN30`, `ACL-DATA-EGRESS-LEGACY`) et génère immédiatement la configuration Cisco IOS-XE et Linux `nftables` prête à auditer.
2. **Transparence mathématique et réduction des faux positifs** : Chaque détection est explicable (entropie en bits/caractère, écart-type $z_t$ par rapport à la baseline EWMA, CV du beaconing) et testable à sec (*Dry-Run*) avant mise en production.
3. **Traçabilité & Conformité (ISO 27001 / Loi 09-08 / Directive Cybersécurité)** : Le journal d'audit SHA-256 prouve mathématiquement qu'aucune trace d'incident ou action SOAR n'a été altérée a posteriori.
