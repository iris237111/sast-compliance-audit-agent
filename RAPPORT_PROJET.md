# Rapport de projet — Agent de conformité et d'audit SAST orchestré

## 1. Résumé

Ce projet construit un orchestrateur pédagogique qui rassemble les alertes de plusieurs analyseurs statiques (Semgrep et CodeQL), les ramène à un format commun, regroupe les doublons, arbitre la sévérité et produit un rapport lisible assorti de références candidates à OWASP ASVS. Une revue par agent IA via Groq est disponible à la demande pour expliquer un constat. Le prototype inclut une commande de démonstration et un mécanisme de score sur des résultats étiquetés.

## 2. Problème et objectif

Deux analyseurs peuvent signaler le même défaut avec des identifiants et des niveaux différents. Les équipes ont alors besoin d'un résumé cohérent, traçable et assez prudent pour ne pas confondre une alerte statique avec une vulnérabilité confirmée. L'objectif est de rendre l'arbitrage explicite et reproductible.

## 3. Architecture

```text
Semgrep / CodeQL ─┐
                  ▼
          Orchestrateur central
                  │
        Lanceur-Analyseurs
                  │
        Normalisation commune
                  ▼
           Déduplicateur
                  ▼
       Évaluateur-Sévérité
                  ▼
           Rédacteur-ASVS
                  ▼
        Rapports Markdown/JSON
                  │
          Revue Groq facultative
          (appel explicite; avis seulement)
```

Le système utilise quatre agents spécialisés déterministes, coordonnés par `SASTOrchestrator`. L'API `run_source` demande l'exécution parallèle de Semgrep et CodeQL puis alimente chaque étape avec le modèle commun `Finding`. L'API `run` accepte aussi des rapports déjà importés. Chaque résultat d'analyseur contient un statut explicite; une défaillance ne devient jamais un rapport vide de réussite.

- **Lanceur-Analyseurs** : accepte JSON/SARIF et exécute les outils avec des tableaux d'arguments, sans shell, délai maximal, versions, codes retour et diagnostics bornés.
- **Déduplicateur** : rapproche les empreintes exactes, puis le chemin normalisé, l'emplacement et CWE; les lignes proches exigent aussi CWE commun et messages suffisamment similaires. Les traces source/sink disponibles dans Semgrep/SARIF contribuent à empêcher des fusions contradictoires. Les conflits CWE au même emplacement, flux incompatibles et similarités juste sous le seuil sont reportés comme rapprochements incertains, sans fusion. Il conserve les preuves, la raison et un identifiant stable.
- **Évaluateur-Sévérité** : prend le maximum des sévérités normalisées, y compris un score numérique transmis comme chaîne; conserve les verdicts et confiances d'origine par analyseur, qualifie la qualité des preuves, expose les désaccords et justifie séparément la confiance. Une confiance élevée traduit uniquement une corroboration définie par les règles; elle n'est ni probabilité ni preuve d'exploitabilité. Chaque alerte est marquée pour revue manuelle.
- **Rédacteur-ASVS** : consulte un catalogue séparé, versionné 5.0.0, avec candidats vérifiés CWE-22, CWE-78, CWE-79, CWE-89, CWE-90, CWE-307, CWE-502, CWE-521, CWE-611, CWE-643, CWE-918 et CWE-1336; distingue les mappings directs des mappings contextuels et conserve une rationale par mapping. Les faiblesses crypto génériques et les faiblesses d'authentification génériques restent non mappées et nécessitent une revue manuelle.

Ces quatre étapes assurent une référence reproductible. En complément, l'interface propose un **agent IA de triage** : il examine les métadonnées d'un seul constat et fournit un résumé, un niveau de preuve indicatif et des vérifications suggérées. L'agent est explicitement appelé par le bouton de revue, ne reçoit pas le code source, et ne peut pas remplacer le verdict ni réduire la sévérité calculée.

Le modèle par défaut est `openai/gpt-oss-20b`, appelé par l'endpoint de chat-completions compatible OpenAI de Groq. L'application demande une réponse en mode objet JSON, puis valide localement les champs attendus; elle plafonne les complétions à 800 tokens et ne réessaie pas automatiquement une requête. Elle ne transmet pas le code source et n'appelle l'API qu'après action explicite dans l'interface. La clé est lue depuis `GROQ_API_KEY` dans l'environnement ou le fichier local `.env` (ignoré par Git). Pour éviter les frais, l'utilisateur doit rester sur le palier Groq gratuit et ne pas ajouter de moyen de paiement ni passer au palier payant; l'application ne peut ni vérifier ni changer le palier du compte. L'utilisateur a validé depuis PowerShell l'authentification, la présence du modèle et une requête de chat minimale; il reste à valider le bouton de revue dans l'interface avec la requête propre au projet.

## 4. Formats d'entrée et sorties

Semgrep fournit un JSON; CodeQL fournit SARIF. Les sorties sont un rapport Markdown pour la lecture et un rapport JSON pour l'évaluation ou l'intégration à un autre système. Chaque alerte conserve outil, identifiant de règle, message, chemin, ligne, CWE disponible et niveau de confiance.

## 5. Règle d'arbitrage

1. Normaliser sévérité, chemin, CWE, emplacement, empreintes et traces source/sink disponibles.
2. Écarter une fusion si les CWE ou les points source/sink disponibles sont incompatibles. Sinon, rapprocher une empreinte identique; à défaut, même chemin/emplacement avec CWE commun (ou règle normalisée lorsque CWE absent); pour une petite différence de ligne, exiger CWE commun et similitude de message configurée. Les matches incertains sont laissés séparés et exposés.
3. Retenir la sévérité maximale du groupe sans jamais l'abaisser et conserver chaque verdict original par outil.
4. Évaluer séparément la qualité des preuves, les accords de sévérité/CWE et le niveau indicatif de confiance. Un désaccord de sévérité plafonne la confiance à MEDIUM; un CWE incompatible, des éléments essentiels manquants ou une confiance source faible/inconnue la réduisent à LOW. HIGH exige sévérités et CWE concordants, empreinte partagée, plusieurs outils et preuves source/sink complètes. Un désaccord ou un manque de preuves déclenche une justification de revue humaine.
5. Conserver chaque preuve brute, l'identifiant stable, la raison de fusion, les matches incertains et les métadonnées d'exécution/import dans les rapports JSON et Markdown.

Cette politique privilégie la prudence : un outil ne peut pas annuler silencieusement un résultat plus sévère d'un autre outil. Une validation humaine reste nécessaire.

## 6. ASVS

Le projet s'appuie sur OWASP ASVS 5.0.0. Le catalogue propose des candidats pour CWE-22 → V5.3.2, CWE-79 → V1.2.1, CWE-89 → V1.2.4, CWE-78 → V1.2.5, CWE-90 → V1.2.6, CWE-643 → V1.2.7, CWE-1336 → V1.3.7, CWE-502 → V1.5.2, CWE-918 → V1.3.6, CWE-611 → V1.5.1, CWE-307 → V6.3.1 et CWE-521 → V6.2.1. Les identifiants et descriptions sont vérifiés dans le [JSON officiel OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.json). Les mappings génériques de chiffrement faible et d'authentification restent manuels; les relations présentes ne constituent pas une attestation de conformité.

## 7. Résultats de l'évaluation

Une exécution réelle a été réalisée sur OWASP Benchmark Python avec Semgrep seul, CodeQL seul et la fusion. Semgrep a analysé 1 230 cas et émis 409 alertes brutes; après regroupement, le score fusionné est TP=147, FP=193, TN=585, FN=305, précision=43,24 %, rappel=32,52 % et F1=37,12 %. Le détail de comparaison, les versions et les limites sont dans [RESULTATS_BENCHMARK.md](RESULTATS_BENCHMARK.md).

Un mini-scénario distinct est aussi fourni dans `examples/reproducible-evaluation/`. Ses rapports bruts sont des fixtures synthétiques et ses métriques sur deux fichiers sont marquées `SIMULATED_FIXTURE_EVALUATION`; elles valident le pipeline d'évaluation, mais ne doivent pas être mêlées aux résultats réels ci-dessus.

Sur Juliet Java 1.3, Semgrep et CodeQL ont été exécutés sur un sous-ensemble de 766 fichiers nommés explicitement `_bad`/`_good`. Le rapport de résultats précise que ces mesures ne représentent pas le corpus complet. L'évaluateur Juliet a depuis été étendu pour reconnaître les méthodes `bad()` et `good*()` dans les fichiers à variantes mélangées, en plus des fichiers explicitement suffixés. Le périmètre effectivement analysé reste toutefois le sous-ensemble scanné; voir [RESULTATS_JULIET.md](RESULTATS_JULIET.md).

### OWASP Benchmark

Le Benchmark fournit des cas positifs et négatifs et un fichier CSV qui associe chaque cas à son CWE et à sa vérité terrain. Le prototype compare les alertes aux cas par identifiant `BenchmarkTest...` et CWE, puis calcule TP, FP, TN, FN, précision, rappel et F1.

### Juliet Test Suite

Juliet organise des cas autour de CWE et distingue des variantes vulnérables (`bad()`, `bad1()` ou fichiers `_bad`) et de contrôle (`good*()` ou fichiers `_good`). Avec `--juliet-root`, l'évaluateur par défaut repère les méthodes, limite les alertes à leurs lignes, et inclut les unités sans constat. Les dossiers générés `antbuild` sont exclus. Les métriques publiées doivent toujours être lues avec le périmètre réellement passé aux analyseurs.

### Commandes reproductibles

```powershell
python -m sast_audit.cli demo --out build/demo
python -m sast_audit.cli analyze --semgrep-json semgrep.json --codeql-sarif codeql.sarif --out build/audit
python -m sast_audit.cli evaluate --report build/audit/report.json --dataset benchmark --expected-csv expectedresults-1.2.csv
python -m sast_audit.cli evaluate --report build/juliet/report.json --dataset juliet --juliet-root chemin/vers/Juliet
```

Pour comparer honnêtement les outils, garder constants les versions des outils, les règles, le corpus et les options, puis rapporter séparément les mesures par CWE et par outil avant fusion.

## 8. Limites et menaces à la validité

- Une alerte peut être fausse ou manquer une vulnérabilité réelle.
- Les règles de déduplication peuvent fusionner à tort deux constats proches ou séparer deux alertes identiques dont les positions diffèrent.
- L'évaluation au niveau du fichier/cas est plus grossière qu'une validation du flux source-vers-sink.
- Le nombre de cas effectivement scorés dépend du corpus et des chemins contenus dans SARIF/JSON.
- Les résultats de benchmarks synthétiques ne prédisent pas directement la performance sur un grand logiciel réel.
- Un résultat vide ne signifie ni absence de risque ni conformité ASVS.

## 9. Conclusion

Le prototype réalise le flux principal demandé : import/exécution d'analyseurs, normalisation, déduplication, arbitrage explicable, références ASVS prudentes, rapports et évaluation indicative sur les corpus. Il propose le mode CLI et une interface graphique Streamlit facultative pour charger des rapports, parcourir les constats et télécharger les sorties. L'étape de démonstration académique consiste à exécuter les outils sur une version donnée des benchmarks et à compléter ce rapport avec les mesures observées, l'environnement et les exemples de faux positifs/faux négatifs.
