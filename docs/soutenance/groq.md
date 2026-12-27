# Rapport d'audit SAST

> Les constats sont des alertes statiques à vérifier manuellement. Les correspondances ASVS sont des pistes, pas une certification de conformité.

## Synthèse

Constats après déduplication : **2**. UNKNOWN: 0 · INFO: 0 · LOW: 0 · MEDIUM: 0 · HIGH: 2 · CRITICAL: 0

## Résultat de déduplication

Entrées normalisées : **3**; constats uniques : **2**; éléments fusionnés : **1**; rapprochements incertains conservés séparément : **0**.

## Exécution des analyseurs

Aucune exécution ou import d'analyseur n'a été consigné pour cette entrée (démonstration ou constats fournis directement).

## Étapes de l'orchestration

- **Lanceur-Analyseurs :** not\_recorded; éléments 3; operation=not\_recorded
- **Déduplicateur :** success; éléments 2; input\_findings=3; unique\_findings=2; merged\_finding\_count=1; uncertain\_match\_count=0
- **Évaluateur-Sévérité :** success; éléments 2; policy=sévérité maximale conservée; confiance établie séparément à partir des preuves, CWE et désaccords; severity\_disagreements=1; cwe\_disagreements=0; manual\_review\_recommended=2
- **Rédacteur-ASVS :** success; éléments 2; asvs\_version=5\.0\.0; mapped\_findings=2; unmapped\_findings\_require\_manual\_review=0

## Constats

### 1. [HIGH] python\.lang\.security\.audit\.dangerous-subprocess-use

- **Identifiant stable :** `sast-cdcbabf7f511f527`
- **Fichier :** `examples/vulnerable\_app\.py:12`
- **Outils :** Semgrep
- **CWE :** CWE-78
- **Décision :** À examiner; confiance MEDIUM — Un outil fournit une confiance déclarée et des éléments suffisants; une corroboration indépendante manque\.
- **Qualité des preuves :** adequate — Règle, message, emplacement et CWE présents; source/sink non tous disponibles\.
- **Accord des analyseurs :** sévérité single\_source; CWE single\_source
- **Arbitrage :** Sévérité maximale conservée \(HIGH\); verdicts sources: sévérités=\{'Semgrep': \['HIGH'\]\}, CWE=\{'Semgrep': \['CWE-78'\]\}\. Accord sévérité=single\_source, CWE=single\_source\. Qualité des preuves=adequate: Règle, message, emplacement et CWE présents; source/sink non tous disponibles\. Règle de fusion: Aucun autre constat associé; constat conservé séparément\.\.
- **Désaccord non résolu :** non
- **Revue manuelle recommandée :** oui
- **ASVS :** OWASP ASVS v5\.0\.0-V1\.2\.5 — Prévention de l'injection de commande système \(candidat direct à vérifier\)
  - v5\.0\.0-V1\.2\.5 — Prévention de l'injection de commande système (direct\_candidate; candidat à vérifier) : L'exigence traite explicitement l'injection de commande OS\. Exigence officielle : Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding\.
- **Verdicts sources :**
  - Semgrep/python\.lang\.security\.audit\.dangerous-subprocess-use: sévérité HIGH, confiance HIGH, CWE CWE-78
  - Revue : Sévérité élevée conservée sans abaissement automatique\.
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve Semgrep / python\.lang\.security\.audit\.dangerous-subprocess-use (HIGH) :** Commande shell construite avec une entrée non fiable — `examples/vulnerable\_app\.py:12`
- **Piste de correction :** Éviter le shell; passer les arguments séparément et valider chaque valeur avec une liste autorisée\.

### 2. [HIGH] py/sql-injection

- **Identifiant stable :** `sast-0cf6becb9e9dc224`
- **Fichier :** `examples/vulnerable\_app\.py:20`
- **Outils :** CodeQL, Semgrep
- **CWE :** CWE-89
- **Décision :** À examiner; confiance LOW — Confiance réduite à LOW car les outils ne s'accordent pas sur la sévérité; le niveau maximal reste retenu par prudence; au moins un outil déclare une confiance faible ou inconnue\. La sévérité conservée et la confiance sont des évaluations distinctes; revue humaine requise\.
- **Qualité des preuves :** adequate — Règle, message, emplacement et CWE présents; source/sink non tous disponibles\.
- **Accord des analyseurs :** sévérité disagreement; CWE agreement
- **Arbitrage :** Sévérité maximale conservée \(HIGH\); verdicts sources: sévérités=\{'CodeQL': \['HIGH'\], 'Semgrep': \['MEDIUM'\]\}, CWE=\{'CodeQL': \['CWE-89'\], 'Semgrep': \['CWE-89'\]\}\. Accord sévérité=disagreement, CWE=agreement\. Qualité des preuves=adequate: Règle, message, emplacement et CWE présents; source/sink non tous disponibles\. Règle de fusion: Même fichier, emplacement et CWE\.
- **Désaccord non résolu :** oui
- **Revue manuelle recommandée :** oui
- **ASVS :** OWASP ASVS v5\.0\.0-V1\.2\.4 — Prévention des injections dans les requêtes \(candidat direct à vérifier\)
  - v5\.0\.0-V1\.2\.4 — Prévention des injections dans les requêtes (direct\_candidate; candidat à vérifier) : L'exigence traite explicitement les requêtes SQL et autres requêtes de données\. Exigence officielle : Verify that data selection or database queries \(e\.g\., SQL, HQL, NoSQL, Cypher\) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks\. This is also relevant when writing stored procedures\.
- **Verdicts sources :**
  - CodeQL/py/sql-injection: sévérité HIGH, confiance UNKNOWN, CWE CWE-89
  - Semgrep/python\.django\.security\.audit\.raw-sql: sévérité MEDIUM, confiance UNKNOWN, CWE CWE-89
  - Revue : Confiance indicative faible\.
  - Revue : Les analyseurs ne s'accordent pas sur la sévérité\.
  - Revue : Sévérité élevée conservée sans abaissement automatique\.
  - Revue : Une alerte SAST n'est pas une preuve d'exploitabilité; validation humaine requise\.
- **Preuve CodeQL / py/sql-injection (HIGH) :** Requête SQL construite avec une entrée non fiable — `examples/vulnerable\_app\.py:20`
- **Preuve Semgrep / python\.django\.security\.audit\.raw-sql (MEDIUM) :** Requête SQL construite par concaténation — `examples/vulnerable\_app\.py:20`
- **Piste de correction :** Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête\.

## Limites

- Semgrep et CodeQL peuvent produire des faux positifs et faux négatifs.
- Une empreinte, un emplacement ou un CWE contribue au rapprochement mais ne prouve pas à lui seul qu'il s'agit de la même vulnérabilité.
- Toute correspondance ASVS doit être vérifiée dans la version 5.0.0 et dans le contexte de l'application.
- Un résultat vide, une exécution échouée ou un outil absent ne constitue pas une preuve d'absence de vulnérabilité.


## Revue locale des agents par constat

### sast-cdcbabf7f511f527 · Compléter les preuves avant de conclure

Réexamen demandé — Aucun
Décisions Groq acceptées — 0 sur 0 requête(s).

- Lanceur-Analyseurs (Local) — Inventorier les trajets de données. Trajets avec origine et destination documentées — 0 sur 1\.
- Déduplicateur (Local) — Comparer les emplacements et les catégories. Une seule alerte dans ce constat\. Aucun doublon à retirer\.
- Évaluateur-Sévérité (Local) — Compléter les preuves avant de conclure. Transmission directe\. Sévérité HIGH · confiance MEDIUM\. Revue humaine requise\.
- Rédacteur-ASVS (Local) — Suivre les données de leur origine à leur destination. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.

**Vérifications humaines**

1. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.
2. Contrôler v5\.0\.0-V1\.2\.5 dans le code\.

### sast-0cf6becb9e9dc224 · Compléter les preuves avant de conclure

Réexamen demandé — Demander au déduplicateur de vérifier le regroupement
Décisions Groq acceptées — 0 sur 0 requête(s).

- Lanceur-Analyseurs (Local) — Relire les confiances des alertes d’origine. Confiances absentes ou faibles — 2 sur 2\.
- Déduplicateur (Local) — Comparer les emplacements et les catégories. Même ligne et catégorie commune\.
- Évaluateur-Sévérité (Local) — Demander au déduplicateur de vérifier le regroupement. Les verdicts divergent\.
- Déduplicateur (Local) — Refaire le regroupement sans empreintes ni tolérance de ligne. Un seul groupe subsiste avec les critères stricts\.
- Évaluateur-Sévérité (Local) — Compléter les preuves avant de conclure. Après réexamen\. Sévérité HIGH · confiance LOW\. Revue humaine requise\.
- Rédacteur-ASVS (Local) — Suivre les données de leur origine à leur destination. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.

**Vérifications humaines**

1. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.
2. Contrôler v5\.0\.0-V1\.2\.4 dans le code\.
3. Documenter les preuves manquantes avant de confirmer le constat\.
4. Justifier les divergences entre les verdicts initiaux\.


## Session d’audit

- Identifiant : `f0760576171e461bb655b65915779981`
- Mode : DÉMO · EXEMPLE
- Horodatage UTC : 2026-12-27T03:47:10.135952+00:00
- Statut : demonstration
- Constat(s) bruts : 3
- Constat(s) normalisés : 3


## Revue collective sur demande

### sast-0cf6becb9e9dc224 · Compléter les preuves avant de conclure

Réexamen demandé — Demander au déduplicateur de vérifier le regroupement
Décisions Groq acceptées — 5 sur 5 requête(s).

- Lanceur-Analyseurs (Groq) — Contrôler les statuts des analyseurs. Semgrep — non renseigné · CodeQL — non renseigné
- Déduplicateur (Groq) — Refaire le regroupement sans empreintes ni tolérance de ligne. Un seul groupe subsiste avec les critères stricts\.
- Évaluateur-Sévérité (Groq) — Demander au déduplicateur de vérifier le regroupement. Les verdicts divergent\.
- Déduplicateur (Local) — Comparer les emplacements et les catégories. Même ligne et catégorie commune\.
- Évaluateur-Sévérité (Groq) — Compléter les preuves avant de conclure. Après réexamen\. Sévérité HIGH · confiance LOW\. Revue humaine requise\.
- Rédacteur-ASVS (Groq) — Comparer les alertes originales avant toute conclusion. Comparer les règles, les emplacements et les preuves de chaque alerte d’origine\.

**Vérifications humaines**

1. Comparer les règles, les emplacements et les preuves de chaque alerte d’origine\.
2. Suivre la donnée depuis sa source jusqu’à l’opération concernée et relever les protections intermédiaires\.
3. Contrôler v5\.0\.0-V1\.2\.4 dans le code\.
4. Documenter les preuves manquantes avant de confirmer le constat\.
5. Justifier les divergences entre les verdicts initiaux\.
