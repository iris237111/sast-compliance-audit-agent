# Rapport d'audit SAST

> Les constats sont des alertes statiques à vérifier manuellement. Les correspondances ASVS sont des pistes, pas une certification de conformité.

## Synthèse

Constats après déduplication : **3**. UNKNOWN: 0 · INFO: 0 · LOW: 0 · MEDIUM: 1 · HIGH: 2 · CRITICAL: 0

## Résultat de déduplication

Entrées normalisées : **3**; constats uniques : **3**; éléments fusionnés : **0**; rapprochements incertains conservés séparément : **0**.

## Exécution des analyseurs

- **Semgrep :** opération scan; statut success; version unknown; durée 92\.562 s; constats 3; code retour 0
  - Commande : `.venv\Scripts\semgrep.exe scan --json --config semgrep_rules.yml examples`
- **CodeQL :** opération scan; statut success; version CodeQL command-line toolchain release 2\.27\.4\.; durée 102\.124 s; constats 0; code retour 0
  - Commande : `data\codeql\codeql\codeql.exe database create build\codeql-ui-f5cfb7e2 --language=python --source-root=examples --build-mode=none`
  - Commande : `data\codeql\codeql\codeql.exe database analyze build\codeql-ui-f5cfb7e2 --format=sarif-latest --output=%TEMP%\sast-audit-l8mvwpge\codeql.sarif --ram=2048 --threads=1`

## Étapes de l'orchestration

- **Lanceur-Analyseurs :** success; éléments 3; operation=scan
- **Déduplicateur :** success; éléments 3; input\_findings=3; unique\_findings=3; merged\_finding\_count=0; uncertain\_match\_count=0
- **Évaluateur-Sévérité :** success; éléments 3; policy=sévérité maximale conservée; confiance établie séparément à partir des preuves, CWE et désaccords; severity\_disagreements=0; cwe\_disagreements=0; manual\_review\_recommended=3
- **Rédacteur-ASVS :** success; éléments 3; asvs\_version=5\.0\.0; mapped\_findings=3; unmapped\_findings\_require\_manual\_review=0

## Constats

### 1. [HIGH] demo\.python\.sql-string-concatenation

- **Identifiant stable :** `sast-b784ddc7a666b457`
- **Fichier :** `reproducible-evaluation/dataset/BenchmarkTest00001.py:2`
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
  - Semgrep/demo\.python\.sql-string-concatenation: sévérité HIGH, confiance MEDIUM, CWE CWE-89
  - Revue : Sévérité élevée conservée sans abaissement automatique\.
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve Semgrep / demo\.python\.sql-string-concatenation (HIGH) :** RequÃªte SQL construite par concatÃ©nation ; vÃ©rifier une entrÃ©e non fiable\. — `reproducible-evaluation/dataset/BenchmarkTest00001.py:2`
- **Piste de correction :** Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête\.

### 2. [HIGH] demo\.python\.sql-string-concatenation

- **Identifiant stable :** `sast-bce34daee0a5e6c4`
- **Fichier :** `vulnerable_app.py:11`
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
  - Semgrep/demo\.python\.sql-string-concatenation: sévérité HIGH, confiance MEDIUM, CWE CWE-89
  - Revue : Sévérité élevée conservée sans abaissement automatique\.
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve Semgrep / demo\.python\.sql-string-concatenation (HIGH) :** RequÃªte SQL construite par concatÃ©nation ; vÃ©rifier une entrÃ©e non fiable\. — `vulnerable_app.py:11`
- **Piste de correction :** Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête\.

### 3. [MEDIUM] demo\.python\.subprocess-shell-true

- **Identifiant stable :** `sast-b3b7bc2fb1dd90fe`
- **Fichier :** `vulnerable_app.py:17`
- **Outils :** Semgrep
- **CWE :** CWE-78
- **Décision :** À confirmer; confiance MEDIUM — Un outil fournit une confiance déclarée et des éléments suffisants; une corroboration indépendante manque\.
- **Qualité des preuves :** adequate — Règle, message, emplacement et CWE présents; source/sink non tous disponibles\.
- **Accord des analyseurs :** sévérité single\_source; CWE single\_source
- **Arbitrage :** Sévérité maximale conservée \(MEDIUM\); verdicts sources: sévérités=\{'Semgrep': \['MEDIUM'\]\}, CWE=\{'Semgrep': \['CWE-78'\]\}\. Accord sévérité=single\_source, CWE=single\_source\. Qualité des preuves=adequate: Règle, message, emplacement et CWE présents; source/sink non tous disponibles\. Règle de fusion: Aucun autre constat associé; constat conservé séparément\.\.
- **Désaccord non résolu :** non
- **Revue manuelle recommandée :** oui
- **ASVS :** OWASP ASVS v5\.0\.0-V1\.2\.5 — Prévention de l'injection de commande système \(candidat direct à vérifier\)
  - v5\.0\.0-V1\.2\.5 — Prévention de l'injection de commande système (direct\_candidate; candidat à vérifier) : L'exigence traite explicitement l'injection de commande OS\. Exigence officielle : Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding\.
- **Verdicts sources :**
  - Semgrep/demo\.python\.subprocess-shell-true: sévérité MEDIUM, confiance MEDIUM, CWE CWE-78
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve Semgrep / demo\.python\.subprocess-shell-true (MEDIUM) :** Appel subprocess avec shell=True ; vÃ©rifier si la commande contient une entrÃ©e non fiable\. — `vulnerable_app.py:17`
- **Piste de correction :** Éviter le shell; passer les arguments séparément et valider chaque valeur avec une liste autorisée\.

## Limites

- Semgrep et CodeQL peuvent produire des faux positifs et faux négatifs.
- Une empreinte, un emplacement ou un CWE contribue au rapprochement mais ne prouve pas à lui seul qu'il s'agit de la même vulnérabilité.
- Toute correspondance ASVS doit être vérifiée dans la version 5.0.0 et dans le contexte de l'application.
- Un résultat vide, une exécution échouée ou un outil absent ne constitue pas une preuve d'absence de vulnérabilité.


## Revue locale des agents par constat

### sast-b784ddc7a666b457 · Compléter les preuves avant de conclure

Réexamen demandé — Aucun
Décisions Groq acceptées — 0 sur 0 requête(s).

- Lanceur-Analyseurs (Local) — Inventorier les trajets de données. Trajets avec origine et destination documentées — 0 sur 1\.
- Déduplicateur (Local) — Comparer les emplacements et les catégories. Une seule alerte dans ce constat\. Aucun doublon à retirer\.
- Évaluateur-Sévérité (Local) — Compléter les preuves avant de conclure. Transmission directe\. Sévérité HIGH · confiance MEDIUM\. Revue humaine requise\.
- Rédacteur-ASVS (Local) — Suivre les données de leur origine à leur destination. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.

**Vérifications humaines**

1. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.
2. Contrôler v5\.0\.0-V1\.2\.4 dans le code\.

### sast-bce34daee0a5e6c4 · Compléter les preuves avant de conclure

Réexamen demandé — Aucun
Décisions Groq acceptées — 0 sur 0 requête(s).

- Lanceur-Analyseurs (Local) — Inventorier les trajets de données. Trajets avec origine et destination documentées — 0 sur 1\.
- Déduplicateur (Local) — Comparer les emplacements et les catégories. Une seule alerte dans ce constat\. Aucun doublon à retirer\.
- Évaluateur-Sévérité (Local) — Compléter les preuves avant de conclure. Transmission directe\. Sévérité HIGH · confiance MEDIUM\. Revue humaine requise\.
- Rédacteur-ASVS (Local) — Suivre les données de leur origine à leur destination. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.

**Vérifications humaines**

1. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.
2. Contrôler v5\.0\.0-V1\.2\.4 dans le code\.

### sast-b3b7bc2fb1dd90fe · Compléter les preuves avant de conclure

Réexamen demandé — Aucun
Décisions Groq acceptées — 0 sur 0 requête(s).

- Lanceur-Analyseurs (Local) — Inventorier les trajets de données. Trajets avec origine et destination documentées — 0 sur 1\.
- Déduplicateur (Local) — Comparer les emplacements et les catégories. Une seule alerte dans ce constat\. Aucun doublon à retirer\.
- Évaluateur-Sévérité (Local) — Compléter les preuves avant de conclure. Transmission directe\. Sévérité MEDIUM · confiance MEDIUM\. Revue humaine requise\.
- Rédacteur-ASVS (Local) — Suivre les données de leur origine à leur destination. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.

**Vérifications humaines**

1. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.
2. Contrôler v5\.0\.0-V1\.2\.5 dans le code\.


## Session d’audit

- Identifiant : `1614f3d097bb435697bc1eeb5f698a45`
- Mode : SCAN LOCAL · SEMGREP / CODEQL
- Horodatage UTC : 2026-12-27T03:56:22.197273+00:00
- Statut : completed
- Constat(s) bruts : 3
- Constat(s) normalisés : 3
