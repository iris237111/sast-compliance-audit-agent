# Résultat réel — OWASP Benchmark Python

Le [résumé JSON publié](examples/published-results/owasp-python.json) reprend les mesures historiques de ce document. Les rapports détaillés restent dans `build/` en local.

## Exécution

- Corpus : OWASP-Benchmark/BenchmarkPython, commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`.
- Vérité terrain : `expectedresults-0.1.csv`, SHA-256 `0C5AE0F9A8CDCB49549C459A25651CC058C7B17D621FC064ADE2BD942DAD80B8`.
- Analyseur Semgrep : Community Edition 1.188.0.
- Analyseur CodeQL : CLI 2.27.4 (bundle Windows officiel, requêtes Python intégrées).
- Configuration : règles publiques Semgrep `p/security-audit`.
- Commande :

```powershell
.\.venv\Scripts\semgrep.exe scan --config p/security-audit --json --output build/benchmark-semgrep.json data/OWASPBenchmarkPython/testcode
python -m sast_audit.cli analyze --semgrep-json build/benchmark-semgrep.json --out build/benchmark-semgrep
python -m sast_audit.cli evaluate --report build/benchmark-semgrep/report.json --dataset benchmark --expected-csv data/OWASPBenchmarkPython/expectedresults-0.1.csv
python -m sast_audit.cli analyze --codeql-source-root data/OWASPBenchmarkPython/testcode --codeql-language python --codeql-build-mode none --codeql-db-out build/codeql-db-benchmark-python --codeql-cli data/codeql/codeql/codeql.exe --codeql-sarif-out build/benchmark-codeql.sarif --out build/benchmark-codeql
python -m sast_audit.cli analyze --semgrep-json build/benchmark-semgrep.json --codeql-sarif build/benchmark-codeql.sarif --source-root data/OWASPBenchmarkPython/testcode --out build/benchmark-fusion
python -m sast_audit.cli evaluate --report build/benchmark-codeql/report.json --dataset benchmark --expected-csv data/OWASPBenchmarkPython/expectedresults-0.1.csv
python -m sast_audit.cli evaluate --report build/benchmark-fusion/report.json --dataset benchmark --expected-csv data/OWASPBenchmarkPython/expectedresults-0.1.csv
```

Semgrep a analysé les **1 230 fichiers de cas** et émis **409 alertes brutes**. Après regroupement par emplacement et CWE, le rapport contient **373 constats**.

CodeQL a été exécuté sur la même racine de sources, en mode Python sans compilation. Son rapport contient **319 constats** après l'arbitrage interne.

## Mesures observées

| Mesure | Résultat |
|---|---:|
| Vrais positifs (TP) | 58 |
| Faux positifs (FP) | 55 |
| Vrais négatifs (TN) | 723 |
| Faux négatifs (FN) | 394 |
| Précision | 51,33 % |
| Rappel | 12,83 % |
| F1 | 20,53 % |
| Taux de faux positifs (FP / (FP + TN)) | 7,07 % |

### Comparaison des outils et fusion

| Configuration | Cas | Constats après déduplication | TP | FP | TN | FN | Précision | Rappel | F1 | Taux FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Semgrep seul | 1 230 | 373 | 58 | 55 | 723 | 394 | 51,33 % | 12,83 % | 20,53 % | 7,07 % |
| CodeQL seul | 1 230 | 319 | 114 | 150 | 628 | 338 | 43,18 % | 25,22 % | 31,84 % | 19,28 % |
| Fusion arbitrée | 1 230 | 647 | 147 | 193 | 585 | 305 | 43,24 % | 32,52 % | 37,12 % | 24,81 % |

La fusion repère **33 cas positifs de plus** que CodeQL seul et améliore le F1 de **31,84 % à 37,12 %**. Elle produit aussi davantage de faux positifs (193 au lieu de 150). Sur les constats par emplacement, 45 groupes contiennent une alerte des deux analyseurs. La fusion augmente surtout le rappel, avec un coût en volume de vérification.

### Résultats par CWE

| CWE | TP | FP | TN | FN |
|---|---:|---:|---:|---:|
| CWE-22 | 0 | 0 | 103 | 65 |
| CWE-78 | 7 | 7 | 0 | 6 |
| CWE-79 | 0 | 0 | 58 | 31 |
| CWE-89 | 0 | 0 | 11 | 5 |
| CWE-90 | 0 | 0 | 13 | 16 |
| CWE-94 | 0 | 0 | 33 | 20 |
| CWE-328 | 0 | 0 | 80 | 71 |
| CWE-330 | 0 | 0 | 227 | 99 |
| CWE-501 | 0 | 0 | 19 | 18 |
| CWE-502 | 18 | 12 | 24 | 0 |
| CWE-601 | 1 | 1 | 20 | 12 |
| CWE-611 | 8 | 20 | 0 | 0 |
| CWE-614 | 24 | 15 | 0 | 0 |
| CWE-643 | 0 | 0 | 135 | 51 |

Ces chiffres sont calculés au niveau du cas de benchmark : un cas positif compte comme détecté seulement si un constat contient le CWE attendu. Le résultat dépend de la version du corpus, de Semgrep et des règles `p/security-audit`. Le rappel faible signifie que cette configuration manque beaucoup de cas du corpus ; le regroupement ne doit pas masquer ce constat.

## Interprétation et limites

Cette mesure ne prouve pas qu'une alerte est exploitable dans une application réelle. Les cas synthétiques du Benchmark ne représentent pas toutes les formes de code et de flux rencontrées dans des projets de production. Les résultats ont été recalculés avec l'évaluateur de cas dédupliqués et comparés sur les mêmes 1 230 identifiants de la vérité terrain. La fusion améliore le rappel et le F1 sur cette exécution, avec davantage de faux positifs.

La commande `sast-audit compare` produit un résumé reproductible en JSON et Markdown, incluant les matrices de confusion, le taux de faux positifs, les résultats par CWE et les deltas de fusion.

Les rapports détaillés sont dans `build/benchmark-semgrep/`, `build/benchmark-codeql/` et `build/benchmark-fusion/`; chaque dossier contient le rapport humain et les métriques JSON.
