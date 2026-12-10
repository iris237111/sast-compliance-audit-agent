# Agent de conformité et d'audit de code SAST orchestré

Prototype pédagogique en Python. Le moteur CLI fonctionne sans dépendance Python externe; l'interface graphique utilise Streamlit en option. Le système prend les résultats de plusieurs analyseurs statiques, normalise les formats, regroupe les constats qui partagent chemin + ligne + CWE (ou règle), conserve la sévérité la plus élevée et rédige des rapports Markdown/JSON avec des pistes ASVS.

## Démarrer en deux minutes

Python 3.10 ou supérieur est nécessaire. Dans PowerShell, depuis ce dossier :

```powershell
python -m sast_audit.cli demo --out build/demo
```

Ouvre ensuite `build/demo/report.md`. La démo ne nécessite ni Semgrep, ni CodeQL, ni téléchargement de benchmark. Elle montre deux constats d'exemple, dont un signalé par les deux outils.

## Interface graphique facultative

Le programme en ligne de commande reste disponible. Pour utiliser aussi une interface graphique dans le navigateur, installe l'option UI puis lance Streamlit :

```powershell
.\.venv\Scripts\python.exe -m pip install "streamlit>=1.50"
.\.venv\Scripts\python.exe -m streamlit run app.py
```

La page démarre en mode démo. Dans **Importer des rapports**, tu peux charger le JSON de Semgrep, le SARIF de CodeQL, ou les deux. La page organise les résultats en une file de triage à deux panneaux : liste filtrable à gauche et détail explicable à droite. Les filtres couvrent la sévérité, l'analyseur et une recherche texte; le tableau indique fichier, ligne, CWE et source. Les rapports Markdown et JSON sont téléchargeables. L'interface s'inspire des workflows de triage et de déduplication de DefectDojo et des filtres d'alertes de GitHub Code Scanning. Elle ne remplace pas les outils : pour lancer les scanners sur du code, utilise les commandes CLI décrites plus bas, puis importe leurs résultats dans la page.

## Démonstration avec Semgrep installé

Le dépôt contient un petit échantillon volontairement vulnérable et deux règles locales, afin de montrer le vrai format JSON Semgrep sans télécharger une règle distante :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install semgrep
New-Item -ItemType Directory -Path build -Force | Out-Null
.\.venv\Scripts\semgrep.exe scan --config semgrep_rules.yml --json --output build/semgrep-demo.json examples
python -m sast_audit.cli analyze --semgrep-json build/semgrep-demo.json --out build/semgrep-report
```

Le fichier dans `examples` ne doit pas être exécuté ni réutilisé en production.

## Lancer sur tes propres résultats

Importer un JSON Semgrep et un SARIF CodeQL :

```powershell
python -m sast_audit.cli analyze --semgrep-json semgrep.json --codeql-sarif codeql.sarif --out build/audit
```

Lancer Semgrep directement (nécessite son installation) :

```powershell
python -m sast_audit.cli analyze --source . --semgrep-config auto --out build/audit
```

Lancer CodeQL sur une base déjà créée (nécessite CodeQL CLI et une base adaptée au langage) :

```powershell
python -m sast_audit.cli analyze --codeql-db chemin/vers/codeql-db --out build/audit
```

Ou créer automatiquement une base, pratique pour Python (sans compilation) :

```powershell
python -m sast_audit.cli analyze --codeql-source-root chemin/vers/depot --codeql-language python --codeql-build-mode none --out build/audit
```

Si CodeQL n'est pas dans le `PATH`, ajoute `--codeql-cli chemin/vers/codeql.exe`.

Pour imposer un pack/repertoire de requêtes : ajouter `--codeql-queries <suite-ou-pack>`. Les commandes réelles peuvent nécessiter une préparation propre au langage (notamment la compilation pour certains langages). Le prototype n'invente pas le type du dépôt ni les étapes de compilation.

Les deux sorties sont `report.md` (lisible par un humain) et `report.json` (machine). CodeQL crée sa base dans `build/codeql-db` pour la commande ci-dessus; les langages compilés peuvent exiger Java ou un build command adapté. L'analyseur ne masque pas les alertes sans accord; l'accord augmente la confiance mais ne prouve pas la vulnérabilité.

## Évaluer avec les jeux ouverts

Télécharge/clône les dépôts officiels sur ta machine (les corpus ne sont pas inclus dans ce dépôt) :

- OWASP Benchmark : https://github.com/OWASP/BenchmarkJava ; conserve son fichier `expectedresults-*.csv` correspondant à la version analysée.
- Variante Python pour une première exécution sans JDK : https://github.com/OWASP-Benchmark/BenchmarkPython
- Juliet Java 1.3 : [suite NIST/SARD #111](https://samate.nist.gov/SARD/test-suites/111), archive publique de 73,2 MB.

Semgrep s'installe dans `.venv` avec `python -m pip install semgrep`. Pour CodeQL, télécharger le bundle Windows depuis [la page officielle d'installation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli) et l'extraire sous `data/codeql`; la commande d'exemple attend `data/codeql/codeql/codeql.exe`. Le bundle n'est pas inclus dans Git.

Les résultats réels sur OWASP Benchmark Python et le sous-ensemble explicitement étiqueté de Juliet Java 1.3 sont documentés dans [RESULTATS_BENCHMARK.md](RESULTATS_BENCHMARK.md) et [RESULTATS_JULIET.md](RESULTATS_JULIET.md). Les sorties brutes et rapports générés restent dans `build/` (ignoré par Git).

Analyse les corpus avec les outils disponibles, puis score le rapport :

```powershell
python -m sast_audit.cli analyze --semgrep-json semgrep.json --codeql-sarif codeql.sarif --out build/benchmark
python -m sast_audit.cli evaluate --report build/benchmark/report.json --dataset benchmark --expected-csv chemin/vers/expectedresults-1.2.csv
python -m sast_audit.cli evaluate --report build/juliet/report.json --dataset juliet --juliet-root chemin/vers/Juliet
```

Pour reproduire la mesure publiée sur les variantes Juliet explicitement nommées, prépare le sous-ensemble avec `scripts/prepare_juliet_subset.py` puis scanne `juliet-labelled/testcases`. L'évaluateur par défaut sait aussi repérer les méthodes vulnérables et sûres cohabitant dans un fichier, mais cette extension ne change pas le périmètre des analyses déjà réalisées.

Exemple d'analyse et de comparaison sur OWASP Benchmark Python avec les deux outils :

```powershell
.\.venv\Scripts\semgrep.exe scan --config p/security-audit --json --output build/benchmark-semgrep.json data/OWASPBenchmarkPython/testcode
python -m sast_audit.cli analyze --codeql-source-root data/OWASPBenchmarkPython/testcode --codeql-language python --codeql-cli data/codeql/codeql/codeql.exe --codeql-sarif-out build/benchmark-codeql.sarif --out build/benchmark-codeql
python -m sast_audit.cli analyze --semgrep-json build/benchmark-semgrep.json --codeql-sarif build/benchmark-codeql.sarif --out build/benchmark-fusion
python -m sast_audit.cli evaluate --report build/benchmark-fusion/report.json --dataset benchmark --expected-csv data/OWASPBenchmarkPython/expectedresults-0.1.csv
```

L'évaluation OWASP Benchmark lit les cas et CWE attendus du CSV officiel. Pour Juliet, `--juliet-root` active par défaut le score des méthodes `bad()`/`good*` et des fichiers explicitement suffixés `_bad`/`_good`. `--juliet-mode explicit` reproduit le sous-ensemble historique. Le score associe les alertes au CWE attendu et à leur ligne dans le corps de la méthode.

## Architecture des agents

1. **Lanceur-Analyseurs** — importe Semgrep JSON / CodeQL SARIF ou exécute Semgrep et CodeQL sur des entrées préparées.
2. **Déduplicateur** — forme des groupes à partir du fichier, de la ligne et du CWE (règle comme repli).
3. **Évaluateur-Sévérité** — conserve la sévérité maximale, expose les outils contributeurs et calcule une confiance indicative.
4. **Rédacteur-ASVS déterministe** — crée un rapport argumenté. Les correspondances précises incluses sont limitées à CWE-89, CWE-78 et CWE-611; les autres restent explicitement à vérifier manuellement.

5. **Agent IA de triage (optionnel)** — sur demande explicite dans l'interface, envoie les métadonnées d'un constat à l'API Gemini, demande un avis structuré en français et propose des vérifications à faire. Il n'a pas accès au code source, ne change ni le verdict ni la sévérité, et son avis doit être vérifié par une personne.

### Activer l'agent IA Gemini

L'agent utilise par défaut le modèle `gemini-3.8-flash`. À la racine du projet, copie `.env.example` vers `.env`, puis ouvre `.env` et remplace `PASTE_YOUR_KEY_HERE` par ta clé Gemini. Le fichier `.env` est ignoré par Git :

```env
GEMINI_API_KEY=colle_ta_cle_ici
GEMINI_MODEL=gemini-3.8-flash
```

Puis démarre Streamlit :

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.port 8502
```

Dans l'application, sélectionne un constat puis clique **Demander l'avis de l'agent IA**. Aucun appel n'est fait sans ce clic. Les données envoyées comprennent le nom du fichier, la ligne, la règle, le CWE, les références ASVS candidates, la sévérité, les analyseurs et la justification déterministe; ni code source, ni message d'alerte complet, ni chemin absolu ne sont transmis. Ne publie pas `.env` et ne colle pas la clé dans le code source. Les limites d'usage et tarifs éventuels dépendent de ton compte Google AI Studio.

## Limites connues

- Les outils SAST ont des faux positifs et faux négatifs; leur sortie n'est pas une preuve d'exploitabilité.
- Le regroupement par chemin + ligne + CWE est volontairement simple; les chemins relatifs et les positions peuvent différer entre outils.
- Une correspondance ASVS candidate ne signifie pas conformité au standard. Version utilisée : ASVS 5.0.0.
- CodeQL doit d'abord disposer d'une base compatible avec le projet; OWASP Benchmark et Juliet ne sont pas téléchargés ni compilés automatiquement.
- Le score dépend de la version des corpus, des packs de règles et de la configuration; note-les dans tout rapport académique.
- L'avis de l'agent IA dépend du modèle et de son accès API; il est consultatif et peut se tromper. L'application conserve le résultat déterministe comme décision de référence.

## Sources de référence

- OWASP ASVS 5.0.0 : https://asvs.owasp.org/
- OWASP Benchmark et ses résultats attendus : https://owasp.org/www-project-benchmark/
- CodeQL CLI : https://docs.github.com/en/code-security/code-scanning/using-codeql-code-scanning-with-your-existing-ci-system/codeql-cli-quickstart
- Semgrep CLI : https://semgrep.dev/docs/cli-reference
- Juliet / NIST SARD : https://samate.nist.gov/SARD/test-suites/
