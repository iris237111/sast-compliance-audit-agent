# Agent de conformité et d'audit de code SAST orchestré

Prisme coordonne Semgrep et CodeQL, regroupe leurs alertes et conserve le niveau de gravité maximal. Quatre rôles spécialisés se partagent une mémoire de travail et préparent une revue humaine. Le moteur fonctionne en Python sans dépendance supplémentaire. Streamlit fournit l’interface. Le mode Groq, sur autorisation explicite, permet au même modèle de prendre des décisions pour chacun des rôles.

## Démonstration et résultats

Le [rapport final de Prisme SAST (PDF, 24 pages)](RAPPORT_FINAL_Prisme_SAST_Israa_SEKKAT.pdf) est disponible directement à la racine du dépôt pour le téléchargement par le professeur. Les [sources LaTeX](SOURCES_LATEX_Prisme_SAST_Israa_SEKKAT.zip) sont également visibles à la racine et incluent les figures et les instructions de compilation. Les copies techniques restent dans output/pdf/.

La première version du rapport reste disponible en [Word](output/Rapport_Prisme_SAST_Israa_SEKKAT.docx) et en [PDF](output/pdf/Rapport_Prisme_SAST_Israa_SEKKAT.pdf).

Le [dossier de soutenance](docs/soutenance/README.md) réunit le guide illustré des six pages, la fiche hors ligne, les rapports du scan réel et le journal des quatre agents avec Groq. Il distingue les alertes simulées de la démonstration des mesures obtenues sur les fichiers d’exemple.

La [version hébergée de Prisme](docs/HEBERGEMENT.md) utilise `streamlit_app.py` et demande un code à usage unique par e-mail. Pour analyser des dossiers sur ton ordinateur, garde le point d’entrée local `app.py`.

## Démarrer en deux minutes

Python 3.10 ou supérieur est nécessaire. Dans PowerShell, depuis ce dossier :

```powershell
python -m sast_audit.cli demo --out build/demo
```

Ouvre ensuite `build/demo/report.md`. La démo ne nécessite ni Semgrep, ni CodeQL, ni téléchargement de benchmark. Elle montre deux constats d'exemple, dont un signalé par les deux outils.

## Interface graphique facultative

**Prisme** est l’interface locale de l’agent d’audit SAST. La barre latérale donne accès à six pages — Vue d’ensemble, Nouvelle analyse, Constats, Rapports, Les quatre agents et Benchmarks. Le mode terminal reste disponible. Le dernier audit est partagé entre toutes les pages de la session, y compris en cas d’échec ou d’analyse partielle.

```powershell
.\.venv\Scripts\python.exe -m pip install "streamlit>=1.50"
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Une nouvelle session affiche la **démonstration** du projet. Ses trois alertes simulées sont regroupées en deux constats par les agents, sans scan ni appel à Groq. Ouvre **Injection SQL** pour comparer les deux sévérités. Le **Guide de démo** du menu permet de recharger l’exemple, ce qui remplace l’audit courant. Un import ou un scan remplace également le résultat précédent. Télécharge le rapport à conserver avant de changer d’audit. La page **Constats** fournit une file filtrable par sévérité, analyseur, CWE et texte, puis affiche le détail du verdict, les preuves d’origine, l’arbitrage, la déduplication, la confiance et les références ASVS candidates. **Benchmarks** charge les résultats présents dans les fichiers du dépôt, sépare les résultats historiques, les fixtures simulées et l’exécution archivée sur deux cas, et indique les périmètres mesurés. Les rapports Markdown et JSON sont disponibles dans **Rapports** pour les audits avec constats, sans constat, partiels et échoués. Dans **Les quatre agents**, compare le journal des deux constats. Les actions de revue sont distinctes du verdict de sécurité. Une alerte SAST demande une confirmation humaine et une piste ASVS ne constitue pas une certification.

Pour analyser un dépôt depuis l’interface, ouvre **Nouvelle analyse → Scanner un dépôt**. Semgrep et CodeQL doivent être installés et accessibles sur la machine. Les résultats réels des outils s’affichent dans l’état d’exécution; une erreur d’un analyseur n’est pas présentée comme un scan réussi.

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

Les deux sorties sont `report.md` (lisible par un humain) et `report.json` (machine). Elles présentent les mêmes statuts par outil, opérations scan/import, versions, durées, codes retour, comptes, étapes d'orchestration et synthèse de déduplication. Les alertes gardent les verdicts d'origine, la qualité de preuve, les indices source/sink disponibles, les rapprochements incertains et les motifs de revue manuelle. CodeQL crée sa base dans `build/codeql-db` pour la commande ci-dessus; les langages compilés peuvent exiger Java ou un build command adapté. L'accord ne prouve pas la vulnérabilité.

## Évaluer avec les jeux ouverts

Télécharge/clône les dépôts officiels sur ta machine (les corpus ne sont pas inclus dans ce dépôt) :

- OWASP Benchmark : https://github.com/OWASP/BenchmarkJava ; conserve son fichier `expectedresults-*.csv` correspondant à la version analysée.
- Variante Python pour une première exécution sans JDK : https://github.com/OWASP-Benchmark/BenchmarkPython
- Juliet Java 1.3 : [suite NIST/SARD #111](https://samate.nist.gov/SARD/test-suites/111), archive publique de 73,2 MB.

Semgrep s'installe dans `.venv` avec `python -m pip install semgrep`. Pour CodeQL, télécharger le bundle Windows depuis [la page officielle d'installation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli) et l'extraire sous `data/codeql`; la commande d'exemple attend `data/codeql/codeql/codeql.exe`. Le bundle n'est pas inclus dans Git.

Les résultats réels sur OWASP Benchmark Python et le sous-ensemble explicitement étiqueté de Juliet Java 1.3 sont documentés dans [RESULTATS_BENCHMARK.md](RESULTATS_BENCHMARK.md) et [RESULTATS_JULIET.md](RESULTATS_JULIET.md). Les sorties brutes et rapports générés restent dans `build/` (ignoré par Git).

Pour comprendre et reproduire le flux d'import, fusion et scoring sur deux cas jouets, voir [l'exemple de mini-évaluation](examples/reproducible-evaluation/README.md). Ses résultats sont explicitement marqués comme fixtures simulées et ne sont pas des mesures OWASP Benchmark ou Juliet.

Analyse les corpus avec les outils disponibles, puis score le rapport :

```powershell
python -m sast_audit.cli analyze --semgrep-json semgrep.json --codeql-sarif codeql.sarif --source-root data/OWASPBenchmarkPython/testcode --out build/benchmark
python -m sast_audit.cli evaluate --report build/benchmark/report.json --dataset benchmark --expected-csv chemin/vers/expectedresults-1.2.csv
python -m sast_audit.cli evaluate --report build/juliet/report.json --dataset juliet --juliet-root chemin/vers/Juliet
```

Pour comparer Semgrep seul, CodeQL seul et la fusion sur les mêmes rapports et le même jeu attendu (JSON + Markdown) :

```powershell
python -m sast_audit.cli compare --semgrep-report build/benchmark-semgrep/report.json --codeql-report build/benchmark-codeql/report.json --fusion-report build/benchmark-fusion/report.json --dataset benchmark --expected-csv data/OWASPBenchmarkPython/expectedresults-0.1.csv --out build/benchmark-comparison.json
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

```text
Sources / rapports JSON-SARIF
            │
            ▼
 Orchestrateur central → Lanceur-Analyseurs → Semgrep + CodeQL
            │
            ▼
 Déduplicateur → Évaluateur-Sévérité → Rédacteur-ASVS → Markdown/JSON
                                                         │
                      Revue des preuves et plan humain ←──┘
```

1. **Lanceur-Analyseurs** — importe Semgrep JSON / CodeQL SARIF, ou lance les deux outils en parallèle. Capture statut, code de sortie, durée, version et erreurs; un échec n'est jamais rendu comme une analyse vide réussie.
2. **Déduplicateur** — identifiant stable; utilise les empreintes identiques, puis fichier/emplacement/CWE, et seulement en proximité configurable une similarité de message. Il conserve les preuves et la raison de chaque fusion. Quand Semgrep ou SARIF fournit un flux, les points source et sink sont conservés; des flux incompatibles, conflits CWE au même emplacement et rapprochements de similarité limites sont signalés sans fusion automatique.
3. **Évaluateur-Sévérité** — normalise labels et scores CVSS texte ou numérique; conserve la sévérité maximale et expose les verdicts sources, la qualité des preuves, les désaccords sévérité/CWE et une confiance séparée. Un désaccord de sévérité plafonne la confiance à MEDIUM; les éléments incomplets, CWE incompatibles ou confiance source faible/inconnue la réduisent à LOW. HIGH requiert des sévérités et CWE concordants, des empreintes partagées et des traces source/sink complètes de plusieurs outils. Cela n'est ni une probabilité ni une preuve d'exploitabilité. Toute alerte reste à examiner manuellement.
4. **Rédacteur-ASVS déterministe** — propose des mappings vérifiés pour CWE-22, CWE-78, CWE-79, CWE-89, CWE-90, CWE-307, CWE-643, CWE-502, CWE-521, CWE-611, CWE-918 et CWE-1336. Les candidats directs et contextuels sont distingués; crypto faible générique et authentification générique restent à examiner manuellement faute d'équivalent direct vérifié.

**Avis textuel distinct (optionnel)** — sur demande explicite dans l'interface, envoie les métadonnées d'un constat à l'API Groq, demande un avis structuré en français et propose des vérifications à faire. Il n'a pas accès au code source, ne change ni le verdict ni la sévérité, et son avis doit être vérifié par une personne.

### Revue multi-agent et mémoire

Le moteur produit une revue locale pour chaque constat. Dans **Les quatre agents → Journal de l’audit**, sélectionne **Injection SQL**. Les deux alertes divergent. L’évaluateur demande un nouveau contrôle au déduplicateur. Celui-ci regroupe à nouveau des copies des alertes en retirant les empreintes et la tolérance de ligne. L’évaluateur relit le résultat. Si le groupe se sépare, le plan doit inclure une validation du regroupement. La démo SQL reste un seul groupe. Sélectionne ensuite **Injection de commandes** pour voir le parcours direct.

- La mémoire de chaque constat contient les résultats des contrôles, les délégations et la priorité de revue. Les rôles ne disposent pas d’une mémoire permanente entre deux audits.
- L’évaluateur peut solliciter le lanceur pour inventorier les traces ou les confiances, ou demander au déduplicateur de vérifier les liens. Une seconde évaluation termine la boucle. Le rédacteur choisit la première vérification et conserve les contrôles obligatoires.
- Le journal local est exporté dans `collaboration` avec le plan de revue. Le journal sur demande est conservé séparément dans `assisted_review`. Markdown reprend les actions, leur origine, les résultats et les vérifications à effectuer. Les mesures historiques restent celles du moteur SAST.
- Pour le mode assisté, configure la clé ci-dessous. Active **Les quatre agents → Activer les quatre agents avec Groq**, lis les données transmises, autorise l’envoi et clique sur **Lancer la revue collective**. Tu peux aussi cocher l’autorisation dans **Nouvelle analyse** avant de démarrer la démo, l’import ou le scan. Dans ce cas, un seul constat est choisi automatiquement, en privilégiant les désaccords puis les doublons incertains.
- Chaque rôle utilise une mission et un choix d’actions distincts. Groq reçoit les compteurs, statuts, niveaux, accords, qualité des preuves, identifiants ASVS et observations structurées. Les messages bruts et chemins sont exclus de cette revue. Le programme valide la décision JSON et exécute un contrôle local autorisé. Le modèle ne peut lancer aucune commande, changer une sévérité, choisir un chemin ni créer une référence. Le rapport indique désormais le mode `groq_assisted`, le modèle effectivement renvoyé par l’API et le nombre de décisions Groq par rôle.
- La revue collective consomme **au maximum 5 requêtes pour un seul constat par audit** avec une limite de 320 tokens de sortie par requête. Une réponse invalide ou un échec coupe les appels suivants de cette revue. Un nouvel audit recrée le budget. L’avis textuel de la fiche est une action séparée.

Dans le terminal, `demo` et `analyze` restent locaux par défaut. Ajouter `--groq-agents` autorise explicitement l’envoi de ces seuls indicateurs pour un constat prioritaire, par exemple `python -m sast_audit.cli demo --groq-agents --out build/demo-assistee`. Contrôle les compteurs `requests`, `accepted` et le motif `fallback` avant d’attribuer une décision au modèle.

### Configurer Groq

L'agent utilise par défaut `openai/gpt-oss-20b`. Il demande une réponse JSON (mode objet), puis valide localement les champs attendus. L’avis textuel indépendant dans la fiche consomme une requête par clic et limite la sortie à 800 tokens, sans relance automatique. Pour rester sans frais, conserve ton compte Groq sur le palier gratuit et n'ajoute pas de moyen de paiement/ne passe pas au palier payant; ce projet ne peut pas changer ton palier de compte. Le palier gratuit reste soumis à des limites de débit et peut refuser des demandes lorsqu'elles sont atteintes. Le modèle disponible et les quotas précis peuvent changer; vérifie-les dans Groq Console. À la racine du projet, copie `.env.example` vers `.env`, puis remplace la valeur fictive par ta clé Groq :

```env
GROQ_API_KEY=colle_ta_cle_groq_ici
GROQ_MODEL=openai/gpt-oss-20b
```

Puis démarre Streamlit :

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.port 8502
```

Dans **Constats**, ouvre une alerte puis **Avis IA facultatif · Groq**. Lis la liste des données transmises, coche la case d’accord et clique sur **Demander un avis**. Ce bouton demande uniquement l’avis textuel. Les données envoyées comprennent le nom du fichier, la ligne, la règle, le CWE, les références ASVS candidates, la sévérité, les analyseurs et la justification déterministe. Le code source, le message d’alerte complet et le chemin absolu restent locaux. Ne publie pas `.env` et ne colle pas la clé dans le code source. Groq impose des limites d’usage qui varient selon le modèle et le palier. Les tests automatiques simulent l’API et ne consomment pas le quota.

## Limites connues

- Les outils SAST ont des faux positifs et faux négatifs; leur sortie n'est pas une preuve d'exploitabilité.
- Le rapprochement par empreinte ou lignes proches avec CWE et message similaire reste une heuristique prudente, non une preuve de vulnérabilité identique.
- Une correspondance ASVS candidate ne signifie pas conformité au standard. Version utilisée : ASVS 5.0.0.
- CodeQL doit d'abord disposer d'une base compatible avec le projet; OWASP Benchmark et Juliet ne sont pas téléchargés ni compilés automatiquement.
- Le score dépend de la version des corpus, des packs de règles et de la configuration; note-les dans tout rapport académique.
- L'avis de l'agent IA dépend du modèle et de son accès API; il est consultatif et peut se tromper. L'application conserve le résultat déterministe comme décision de référence.
- Les références ASVS sont des candidats, pas une table CWE-ASVS officielle exhaustive. Une faiblesse crypto générique ou un CWE d'authentification sans correspondance directement vérifiée reste sans mapping.

## Validation d'intégration sur Windows

Ces commandes vérifient les exécutables, exécutent Semgrep et CodeQL en parallèle, créent une base CodeQL, écrivent un SARIF, puis produisent le rapport de fusion :

```powershell
Test-Path .\.venv\Scripts\semgrep.exe
Test-Path .\data\codeql\codeql\codeql.exe
& .\.venv\Scripts\semgrep.exe --version
& .\data\codeql\codeql\codeql.exe version
python -m sast_audit.cli analyze --source examples --codeql-source-root examples --codeql-language python --codeql-cli data/codeql/codeql/codeql.exe --semgrep-config semgrep_rules.yml --codeql-sarif-out build/integration/codeql.sarif --timeout 900 --out build/integration
```

Le rapport `build/integration/report.json` contient les statuts et constats; `build/integration/codeql.sarif` est la sortie SARIF de CodeQL. Pour fusionner des rapports bruts déjà produits :

```powershell
& .\.venv\Scripts\semgrep.exe scan --config semgrep_rules.yml --json --output build/integration/semgrep.json examples
python -m sast_audit.cli analyze --semgrep-json build/integration/semgrep.json --codeql-sarif build/integration/codeql.sarif --source-root examples --out build/integration-import
```

Des rapports JSON Semgrep bruts et SARIF CodeQL bruts sont acceptés directement; les `report.json` normalisés du projet peuvent aussi être importés, et leurs preuves par analyseur sont réhydratées. Avec `--codeql-source-root`, le CLI choisit par défaut un dossier de base unique sous `build/`. Si un dossier explicite `--codeql-db-out` existe déjà, il n'est jamais effacé implicitement : choisis un nouveau chemin ou ajoute `--rebuild-codeql-db` pour autoriser explicitement son remplacement. Ces commandes dépendent de la présence des outils et des accès nécessaires; la suite automatisée, elle, utilise des sous-processus simulés.

## Tests automatisés

Installer les dépendances de test dans l'environnement virtuel, puis lancer la suite :

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m pytest -q
```

Les tests simulent les appels réseau et sous-processus; ils ne requièrent ni clé Groq ni scan des corpus complets.

## Sources de référence

- OWASP ASVS 5.0.0 : https://asvs.owasp.org/
- Groq supported models : https://console.groq.com/docs/models
- Groq API reference : https://console.groq.com/docs/api-reference
- Groq rate limits and free-tier quotas : https://console.groq.com/docs/rate-limits
- Groq structured outputs : https://console.groq.com/docs/structured-outputs
- OWASP Benchmark et ses résultats attendus : https://owasp.org/www-project-benchmark/
- CodeQL CLI : https://docs.github.com/en/code-security/code-scanning/using-codeql-code-scanning-with-your-existing-ci-system/codeql-cli-quickstart
- Semgrep CLI : https://semgrep.dev/docs/cli-reference
- Juliet / NIST SARD : https://samate.nist.gov/SARD/test-suites/
