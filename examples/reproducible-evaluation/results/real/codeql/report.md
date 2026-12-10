# Rapport d'audit SAST

> Les constats sont des alertes statiques à vérifier manuellement. Les correspondances ASVS sont des pistes, pas une certification de conformité.

## Synthèse

Constats après déduplication : **0**. UNKNOWN: 0 · INFO: 0 · LOW: 0 · MEDIUM: 0 · HIGH: 0 · CRITICAL: 0

## Résultat de déduplication

Entrées normalisées : **0**; constats uniques : **0**; éléments fusionnés : **0**; rapprochements incertains conservés séparément : **0**.

## Exécution des analyseurs

- **CodeQL import :** opération import; statut imported; version unknown; durée 0\.0 s; constats 0; code retour None

## Étapes de l'orchestration

- **Lanceur-Analyseurs :** imported; éléments 0; operation=import
- **Déduplicateur :** success; éléments 0; input\_findings=0; unique\_findings=0; merged\_finding\_count=0; uncertain\_match\_count=0
- **Évaluateur-Sévérité :** success; éléments 0; policy=sévérité maximale conservée; confiance établie séparément à partir des preuves, CWE et désaccords; severity\_disagreements=0; cwe\_disagreements=0; manual\_review\_recommended=0
- **Rédacteur-ASVS :** success; éléments 0; asvs\_version=5\.0\.0; mapped\_findings=0; unmapped\_findings\_require\_manual\_review=0

## Constats

Aucun constat dans les fichiers d'entrée fournis. Un échec d'analyseur ne doit pas être interprété comme une absence de vulnérabilités.
## Limites

- Semgrep et CodeQL peuvent produire des faux positifs et faux négatifs.
- Une empreinte, un emplacement ou un CWE contribue au rapprochement mais ne prouve pas à lui seul qu'il s'agit de la même vulnérabilité.
- Toute correspondance ASVS doit être vérifiée dans la version 5.0.0 et dans le contexte de l'application.
- Un résultat vide, une exécution échouée ou un outil absent ne constitue pas une preuve d'absence de vulnérabilité.
