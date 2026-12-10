# Rapport d'audit SAST

> Les constats sont des alertes statiques à vérifier manuellement. Les correspondances ASVS sont des pistes, pas une certification de conformité.

## Synthèse

Constats après déduplication : **1**. UNKNOWN: 0 · INFO: 0 · LOW: 0 · MEDIUM: 0 · HIGH: 1 · CRITICAL: 0

## Résultat de déduplication

Entrées normalisées : **2**; constats uniques : **1**; éléments fusionnés : **1**; rapprochements incertains conservés séparément : **0**.

## Exécution des analyseurs

- **Semgrep import :** opération import; statut imported; version unknown; durée 0\.0 s; constats 1; code retour None
- **CodeQL import :** opération import; statut imported; version unknown; durée 0\.0 s; constats 1; code retour None

## Étapes de l'orchestration

- **Lanceur-Analyseurs :** imported; éléments 2; operation=import
- **Déduplicateur :** success; éléments 1; input\_findings=2; unique\_findings=1; merged\_finding\_count=1; uncertain\_match\_count=0
- **Évaluateur-Sévérité :** success; éléments 1; policy=sévérité maximale conservée; confiance établie séparément à partir des preuves, CWE et désaccords; severity\_disagreements=0; cwe\_disagreements=0; manual\_review\_recommended=1
- **Rédacteur-ASVS :** success; éléments 1; asvs\_version=5\.0\.0; mapped\_findings=1; unmapped\_findings\_require\_manual\_review=0

## Constats

### 1. [HIGH] py/sql-injection-mini

- **Identifiant stable :** `sast-a6962b5cd9f8ad13`
- **Fichier :** `dataset/BenchmarkTest00001\.py:2`
- **Outils :** CodeQL \(fixture simulée\), Semgrep
- **CWE :** CWE-89
- **Décision :** À examiner; confiance HIGH — Outils distincts, sévérités et CWE concordants, empreinte partagée et flux source/sink disponibles; corroboration forte, mais pas preuve d'exploitabilité\.
- **Qualité des preuves :** strong — Règle, message et emplacement présents; un point source et un point sink du flux sont disponibles\.
- **Accord des analyseurs :** sévérité agreement; CWE agreement
- **Arbitrage :** Sévérité maximale conservée \(HIGH\); verdicts sources: sévérités=\{'CodeQL \(fixture simulée\)': \['HIGH'\], 'Semgrep': \['HIGH'\]\}, CWE=\{'CodeQL \(fixture simulée\)': \['CWE-89'\], 'Semgrep': \['CWE-89'\]\}\. Accord sévérité=agreement, CWE=agreement\. Qualité des preuves=strong: Règle, message et emplacement présents; un point source et un point sink du flux sont disponibles\. Règle de fusion: Empreinte identique: mini-shared-fingerprint\.
- **Désaccord non résolu :** non
- **Revue manuelle recommandée :** oui
- **ASVS :** OWASP ASVS v5\.0\.0-V1\.2\.4 — Prévention des injections dans les requêtes \(candidat direct à vérifier\)
  - v5\.0\.0-V1\.2\.4 — Prévention des injections dans les requêtes (direct\_candidate; candidat à vérifier) : L'exigence traite explicitement les requêtes SQL et autres requêtes de données\.
- **Verdicts sources :**
  - CodeQL \(fixture simulée\)/py/sql-injection-mini: sévérité HIGH, confiance HIGH, CWE CWE-89
  - Semgrep/mini\.python\.sql-string-concatenation: sévérité HIGH, confiance HIGH, CWE CWE-89
  - Revue : Sévérité élevée conservée sans abaissement automatique\.
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve CodeQL \(fixture simulée\) / py/sql-injection-mini (HIGH) :** SQL query is constructed with untrusted input — `dataset/BenchmarkTest00001\.py:2`
  - **Flux source/sink :** source dataset/BenchmarkTest00001\.py:1; sink dataset/BenchmarkTest00001\.py:3
- **Preuve Semgrep / mini\.python\.sql-string-concatenation (HIGH) :** SQL query is constructed with untrusted input — `dataset/BenchmarkTest00001\.py:2`
  - **Flux source/sink :** source dataset/BenchmarkTest00001\.py:1; sink dataset/BenchmarkTest00001\.py:3
- **Piste de correction :** Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête\.

## Limites

- Semgrep et CodeQL peuvent produire des faux positifs et faux négatifs.
- Une empreinte, un emplacement ou un CWE contribue au rapprochement mais ne prouve pas à lui seul qu'il s'agit de la même vulnérabilité.
- Toute correspondance ASVS doit être vérifiée dans la version 5.0.0 et dans le contexte de l'application.
- Un résultat vide, une exécution échouée ou un outil absent ne constitue pas une preuve d'absence de vulnérabilité.
