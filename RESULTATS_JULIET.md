# Résultat réel — Juliet Java 1.3 (sous-ensemble étiqueté)

Le [résumé JSON publié](examples/published-results/juliet-java.json) reprend les mesures historiques de ce document. Les rapports détaillés restent dans `build/` en local.

## Corpus et périmètre

La suite source est **Juliet Java 1.3**, test suite NIST/SARD #111. NIST annonce 28 881 cas dans la suite complète; l'archive est de 73,2 MB et son SHA-256 publié est `d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60`. Le corpus est dans le domaine public / CC0 selon la page NIST : https://samate.nist.gov/SARD/test-suites/111.

Le score ci-dessous porte uniquement sur **766 fichiers** dont le nom marque explicitement la variante `_bad` ou `_good` : 750 cas positifs et 16 fichiers de contrôle. Les autres fichiers Juliet, qui peuvent réunir méthodes vulnérables et sûres dans une même source, sont exclus du score. C'est un sous-ensemble utile pour comparer des alertes au niveau fichier, pas une mesure exhaustive des 28 881 cas.

## Outils et exécution

- Semgrep Community Edition 1.188.0, pack public `p/security-audit`.
- CodeQL CLI 2.27.4, pack Java intégré, base créée sans compilation (`java-kotlin`, `none`).
- Semgrep a produit 108 constats; CodeQL 17; le rapport fusionné en contient 111 après déduplication. Quatorze groupes contiennent des constats des deux outils.

```powershell
python scripts/prepare_juliet_subset.py --source data/JulietJava/source/Java/src/testcases --support data/JulietJava/source/Java/src/testcasesupport --out juliet-labelled
.\.venv\Scripts\semgrep.exe scan --config p/security-audit --no-git-ignore --json --output build/juliet-semgrep.json juliet-labelled/testcases
python -m sast_audit.cli analyze --semgrep-json build/juliet-semgrep.json --source-root juliet-labelled --out build/juliet-semgrep
python -m sast_audit.cli analyze --codeql-source-root juliet-labelled --codeql-language java-kotlin --codeql-build-mode none --codeql-db-out build/codeql-db-juliet-labelled --codeql-cli data/codeql/codeql/codeql.exe --codeql-sarif-out build/juliet-codeql.sarif --out build/juliet-codeql
python -m sast_audit.cli analyze --semgrep-json build/juliet-semgrep.json --codeql-sarif build/juliet-codeql.sarif --source-root juliet-labelled --out build/juliet-fusion
python -m sast_audit.cli evaluate --report build/juliet-semgrep/report.json --dataset juliet --juliet-root juliet-labelled/testcases --juliet-mode explicit
python -m sast_audit.cli evaluate --report build/juliet-codeql/report.json --dataset juliet --juliet-root juliet-labelled/testcases --juliet-mode explicit
python -m sast_audit.cli evaluate --report build/juliet-fusion/report.json --dataset juliet --juliet-root juliet-labelled/testcases --juliet-mode explicit
```

## Mesures

| Configuration | Cas évalués | TP | FP | TN | FN | Précision | Rappel | F1 | Taux FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep | 766 | 82 | 0 | 16 | 668 | 100 % | 10,93 % | 19,71 % | 0 % |
| CodeQL | 766 | 0 | 0 | 16 | 750 | N/A | 0 % | 0 % | 0 % |
| Fusion | 766 | 82 | 0 | 16 | 668 | 100 % | 10,93 % | 19,71 % | 0 % |

Les vrais positifs Semgrep de ce sous-ensemble sont concentrés sur CWE-89 (60 cas) et CWE-90 (12 cas). CodeQL a signalé certaines faiblesses présentes dans les mêmes fichiers, mais avec un CWE différent de la faiblesse attendue du cas; le score strict CWE ne les compte donc pas comme détection de ce cas.

## Vérification du mode d'évaluation par méthode

L'évaluateur a été étendu au mode par défaut `full`, qui sait aussi inventorier les méthodes `bad()`/`bad1()`/`good*()` et comparer l'alerte à la ligne et au CWE de la méthode. Le mode a été relancé sur les **mêmes 766 fichiers déjà analysés**. Les scores restent donc ceux du sous-ensemble et ne constituent pas une nouvelle analyse de l'ensemble Juliet.

| Configuration | Unités | TP | FP | TN | FN | Précision | Rappel | F1 | Taux FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep | 766 | 82 | 0 | 16 | 668 | 100 % | 10,93 % | 19,71 % | 0 % |
| CodeQL | 766 | 0 | 0 | 16 | 750 | N/A | 0 % | 0 % | 0 % |
| Fusion | 766 | 82 | 0 | 16 | 668 | 100 % | 10,93 % | 19,71 % | 0 % |

Les sorties de cette exécution du mode `full` sont dans `build/juliet-semgrep/evaluation-full-mode.json`, `build/juliet-codeql/evaluation-full-mode.json` et `build/juliet-fusion/evaluation-full-mode.json`. Le corpus complet contient 46 793 fichiers Java dans l'installation locale; son analyse complète par les deux outils n'a pas été effectuée ici.

## Interprétation

La précision de CodeQL est **indéfinie (N/A)** selon ce protocole : TP / (TP + FP) = 0 / 0. L'évaluateur numérique renvoie 0 dans ce cas par convention. Les 17 alertes brutes ne correspondent pas au CWE attendu et ne sont pas comptées comme détections du scénario. Cela ne signifie pas que ces 17 alertes ont été validées comme fausses.

Le score de 100 % de précision reflète seulement 16 fichiers `_good` explicites et ne doit pas être généralisé aux autres fichiers Juliet. Le faible rappel indique que les règles sélectionnées ne détectent qu'une petite fraction des variantes positives de ce sous-ensemble. Le score CodeQL nul signifie qu'aucune alerte CodeQL de ce sous-ensemble n'a correspondu au CWE attendu sous la configuration utilisée; ce n'est pas une preuve que CodeQL ne détecte aucune vulnérabilité Java.

Les rapports complets et les mesures JSON sont enregistrés sous `build/juliet-semgrep/`, `build/juliet-codeql/` et `build/juliet-fusion/`.
