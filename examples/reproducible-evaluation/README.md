# Mini-évaluation reproductible (fixtures simulées)

Ce mini-exemple vérifie le chemin d'importation, de fusion et de scoring sur deux cas jouets inspirés du format OWASP Benchmark. Ce n'est **pas** une exécution de Semgrep ou CodeQL et ses métriques ne sont **pas** des résultats de benchmark publiables. Les fichiers JSON/SARIF sont des fixtures synthétiques écrites à la main; le sous-ensemble et sa vérité terrain sont locaux à ce dossier.

## Contenu

- `dataset/BenchmarkTest00001.py` : cas SQL construit par concaténation, étiqueté positif.
- `dataset/BenchmarkTest00002.py` : cas paramétré, étiqueté négatif.
- `expectedresults-mini.csv` : vérité terrain réduite à ces deux cas.
- `semgrep-rules.yml` : règle locale de démonstration à utiliser pour une véritable exécution Semgrep.
- `raw/semgrep.fixture.json` et `raw/codeql.fixture.sarif` : fixtures simulées au format scanner, comprenant un flux source/sink synthétique.
- `results/` : rapports normalisés Semgrep/CodeQL, fusion et métriques générés à partir des fixtures.
- `results/real/` : sorties brutes et résultats réellement générés par Semgrep 1.188.0 et CodeQL 2.27.4 sur ces deux fichiers, avec les rapports normalisés, la fusion et les métriques correspondants.

La règle YAML indique le type de signal qui serait recherché, mais les traces et empreintes des fichiers `raw/` sont simulées. Le SARIF ne vient pas d'une exécution CodeQL. Cette distinction évite de confondre validation du pipeline et validation de scanners réels.

## Reproduire les sorties de fixtures

Depuis la racine du dépôt, dans PowerShell, une commande reconstruit les rapports normalisés séparés, la fusion, le score, et ajoute des métadonnées de provenance au JSON des métriques :

```powershell
python scripts/run_mini_evaluation.py
```

Le rapport fusionné doit compter le cas positif comme détecté si une alerte porte le CWE-89 et le cas négatif comme non détecté. `results/fusion/metrics.json` porte un champ `provenance.classification` qui marque la mesure comme simulée. Les métriques décrivent seulement ces deux lignes de fixture, pas OWASP Benchmark Python/Java, Juliet, ni la capacité réelle de Semgrep ou CodeQL. Pour une évaluation réelle, suis les procédures de `RESULTATS_BENCHMARK.md` et `RESULTATS_JULIET.md` avec les outils installés et archive leurs sorties brutes.

## Scanner Semgrep pour une vraie exécution locale

```powershell
.\.venv\Scripts\semgrep.exe scan --config examples/reproducible-evaluation/semgrep-rules.yml --json --output build/mini-semgrep-real.json examples/reproducible-evaluation/dataset
```

Ce fichier généré est un résultat réel de Semgrep uniquement après exécution effective de la commande. Il ne remplace pas la fixture sous `raw/`. Pour produire un SARIF CodeQL réel, lancer `sast_audit.cli analyze` avec `--codeql-source-root examples/reproducible-evaluation/dataset`, `--codeql-language python`, `--codeql-cli ...` et `--codeql-sarif-out ...`; CodeQL doit être installé et terminer correctement.

## Exécution réelle observée

Le 10 décembre 2026, les deux scanners ont été exécutés sur les deux fichiers locaux avec la configuration ci-dessus et les requêtes Python fournies par le bundle CodeQL. Semgrep a terminé avec succès et détecté un cas CWE-89. CodeQL a terminé avec succès et émis zéro résultat SARIF. Le rapport fusionné réel contient donc le constat Semgrep; l'évaluateur obtient TP=1, FP=0, TN=1, FN=0 et F1=1,0 **sur ces seuls deux cas synthétiques**. Ces chiffres ne sont pas des résultats OWASP Benchmark/Juliet et ne mesurent pas la performance générale des analyseurs. Zéro alerte CodeQL ne signifie pas absence de vulnérabilité.

Les sorties sont archivées sous `results/real/`: JSON brut Semgrep et SARIF CodeQL dans `raw/`, rapports importés séparés dans `semgrep/` et `codeql/`, fusion dans `fusion/`, métriques dans `fusion/metrics.json`, et versions/commandes dans `scanner-execution.json`. Les chemins propres à la machine ont été remplacés par des chemins relatifs ou des marqueurs; les alertes, versions et compteurs restent ceux de l'exécution. Pour relancer les vrais outils et reconstruire ces sorties, depuis la racine du dépôt sous Windows avec les exécutables disponibles :

```powershell
.\.venv\Scripts\python.exe scripts/run_mini_real_evaluation.py
```

Le script crée un nom de base CodeQL unique pour chaque lancement; il ne supprime pas une base précédente. Il requiert les exécutables Semgrep et CodeQL, l'environnement Python du dépôt et les requêtes Python CodeQL intégrées.
