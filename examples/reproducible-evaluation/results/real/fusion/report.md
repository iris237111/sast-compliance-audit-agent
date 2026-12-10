# Rapport d'audit SAST

> Les constats sont des alertes statiques à vérifier manuellement. Les correspondances ASVS sont des pistes, pas une certification de conformité.

## Synthèse

Constats après déduplication : **1**. UNKNOWN: 0 · INFO: 0 · LOW: 0 · MEDIUM: 0 · HIGH: 1 · CRITICAL: 0

## Résultat de déduplication

Entrées normalisées : **1**; constats uniques : **1**; éléments fusionnés : **0**; rapprochements incertains conservés séparément : **0**.

## Exécution des analyseurs

- **Semgrep import :** opération import; statut imported; version unknown; durée 0\.0 s; constats 1; code retour None
- **CodeQL import :** opération import; statut imported; version unknown; durée 0\.0 s; constats 0; code retour None

## Étapes de l'orchestration

- **Lanceur-Analyseurs :** imported; éléments 1; operation=import
- **Déduplicateur :** success; éléments 1; input\_findings=1; unique\_findings=1; merged\_finding\_count=0; uncertain\_match\_count=0
- **Évaluateur-Sévérité :** success; éléments 1; policy=sévérité maximale conservée; confiance établie séparément à partir des preuves, CWE et désaccords; severity\_disagreements=0; cwe\_disagreements=0; manual\_review\_recommended=1
- **Rédacteur-ASVS :** success; éléments 1; asvs\_version=5\.0\.0; mapped\_findings=1; unmapped\_findings\_require\_manual\_review=0

## Constats

### 1. [HIGH] mini\.python\.sql-string-concatenation

- **Identifiant stable :** `sast-73de11d229f9f2f7`
- **Fichier :** `dataset/BenchmarkTest00001\.py:2`
- **Outils :** Semgrep
- **CWE :** CWE-89
- **Décision :** À examiner; confiance MEDIUM — Un outil fournit une confiance déclarée et des éléments suffisants; une corroboration indépendante manque\.
- **Qualité des preuves :** adequate — Règle, message, emplacement et CWE présents; source/sink non tous disponibles\.
- **Accord des analyseurs :** sévérité single\_source; CWE single\_source
- **Arbitrage :** Sévérité maximale conservée \(HIGH\); verdicts sources: sévérités=\{'Semgrep': \['HIGH'\]\}, CWE=\{'Semgrep': \['CWE-89'\]\}\. Accord sévérité=single\_source, CWE=single\_source\. Qualité des preuves=adequate: Règle, message, emplacement et CWE présents; source/sink non tous disponibles\. Règle de fusion: Aucun autre constat associé; constat conservé séparément\.\.
- **Désaccord non résolu :** non
- **Revue manuelle recommandée :** oui
- **ASVS :** OWASP ASVS v5\.0\.0-V1\.2\.4 — Prévention des injections dans les requêtes \(candidat direct à vérifier\)
  - v5\.0\.0-V1\.2\.4 — Prévention des injections dans les requêtes (direct\_candidate; candidat à vérifier) : L'exigence traite explicitement les requêtes SQL et autres requêtes de données\. Exigence officielle : Verify that data selection or database queries \(e\.g\., SQL, HQL, NoSQL, Cypher\) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks\. This is also relevant when writing stored procedures\.
- **Verdicts sources :**
  - Semgrep/mini\.python\.sql-string-concatenation: sévérité HIGH, confiance HIGH, CWE CWE-89
  - Revue : Sévérité élevée conservée sans abaissement automatique\.
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve Semgrep / mini\.python\.sql-string-concatenation (HIGH) :** SQL query uses concatenated input; validate data flow manually\. — `dataset/BenchmarkTest00001\.py:2`
- **Piste de correction :** Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête\.

## Limites

- Semgrep et CodeQL peuvent produire des faux positifs et faux négatifs.
- Une empreinte, un emplacement ou un CWE contribue au rapprochement mais ne prouve pas à lui seul qu'il s'agit de la même vulnérabilité.
- Toute correspondance ASVS doit être vérifiée dans la version 5.0.0 et dans le contexte de l'application.
- Un résultat vide, une exécution échouée ou un outil absent ne constitue pas une preuve d'absence de vulnérabilité.
