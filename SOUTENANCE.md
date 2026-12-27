# Notes courtes pour présenter le projet

## Présentation en 90 secondes

« Mon projet est coordonné par un orchestrateur Python qui coordonne quatre rôles spécialisés. Ils partagent les résultats de leurs vérifications et peuvent demander un réexamen. Le Lanceur-Analyseurs exécute Semgrep et CodeQL en parallèle ou importe leurs rapports; le Déduplicateur rapproche prudemment les constats avec empreintes, chemins, CWE et lignes; l'Évaluateur-Sévérité conserve le niveau maximal et trace les désaccords; le Rédacteur-ASVS ajoute des exigences candidates versionnées. Les sorties Markdown et JSON gardent les preuves, versions et erreurs d'exécution. Une alerte reste à confirmer par un analyste.

J'ai évalué les outils sur OWASP Benchmark Python. La fusion obtient un F1 de 37,12 %, contre 31,84 % pour CodeQL seul et 20,53 % pour Semgrep seul. Elle augmente le rappel à 32,52 %, avec 193 faux positifs : elle capte plus de cas, mais demande davantage de triage. Sur un sous-ensemble explicitement étiqueté de Juliet Java, Semgrep a détecté 82 cas positifs sur 750 et CodeQL n'a pas produit d'alerte avec le CWE attendu dans cette sélection. Cette mesure Juliet est limitée aux fichiers `_bad`/`_good`, pas à toute la suite.

Dans le cas SQL, l’évaluateur renvoie le dossier au déduplicateur. Il veut savoir si le regroupement tient encore avec des critères plus stricts. La réponse revient en mémoire et sert à préparer le plan de vérification. Avec mon accord, chacun des quatre rôles peut consulter le même modèle Groq pour choisir ses actions. Python valide ces choix et garde la gravité maximale. Sans connexion, des règles locales assurent la continuité.

Le système ne certifie pas une application conforme à ASVS : les références sont des pistes de revue, et les benchmarks synthétiques ne prédisent pas exactement le résultat sur un projet réel. L'évaluateur Juliet sait repérer des variantes `bad()` et `good*()` dans un même fichier; les chiffres présentés restent ceux du sous-ensemble analysé, pas une analyse exhaustive des 46 793 fichiers du corpus local. »

**Provenance des décisions.** Le journal distingue « Local » et « Groq ». Une réponse acceptée se reconnaît à son origine et au compteur. Les tests automatiques utilisent un modèle simulé. Un ancien avis textuel réussi ne valide pas à lui seul le nouveau parcours collectif.

## Démonstration locale

Pour une démonstration courte qui ne dépend pas du réseau ni des outils installés :

```powershell
python -m sast_audit.cli demo --out build/demo
```

Ouvrir ensuite `build/demo/report.md`. Préciser que cette commande utilise des constats d'exemple. En option, l'interface graphique se lance avec `python -m streamlit run app.py`; elle démarre sur la même démonstration et peut importer les rapports d'analyseurs. Les résultats réels de référence et les commandes complètes se trouvent dans [RESULTATS_BENCHMARK.md](RESULTATS_BENCHMARK.md) et [RESULTATS_JULIET.md](RESULTATS_JULIET.md).

Dans **Prisme**, commencer par **Vue d’ensemble → Injection SQL**. Sur les trois alertes simulées, deux concernent la même ligne et le même type de faiblesse. Montrer les sévérités de Semgrep et de CodeQL, puis expliquer pourquoi la sévérité retenue est élevée et la confiance plus faible. Ouvrir **Pistes de conformité ASVS** pour expliquer ce qu’il reste à vérifier dans le code. Cliquer sur **Voir le journal des agents**. Dans **Journal de l’audit**, montrer les étapes 3, 4 et 5 du SQL en local. L’évaluateur pose une question, le déduplicateur réexamine le groupe puis l’évaluateur exploite la réponse. Ouvrir **Mémoire partagée du constat**, puis choisir **Injection de commandes** pour montrer la transmission directe. Le second onglet détaille le rôle des agents.

Pour une revue assistée, choisir le SQL puis **Activer les quatre agents avec Groq**. Autoriser les métadonnées et cliquer sur **Lancer la revue collective**. Une seule revue collective par audit, cinq requêtes au maximum. Montrer la bannière `Mode agentique actif`, le modèle Groq, la source de chaque décision et le plan humain. Un incident Groq laisse un journal local ou mixte. La revue peut emprunter un autre parcours que la démo locale.

Pour présenter l’avis facultatif, configurer `GROQ_API_KEY` dans le fichier `.env` à la racine avant le lancement. Sur la fiche d’un constat, ouvrir **Avis IA facultatif · Groq**, lire et accepter l’envoi des métadonnées puis cliquer sur **Demander un avis**. Ne pas montrer ni envoyer la clé API. Garder le compte Groq sur le palier gratuit.

## Diapositive — gain et coût de la fusion sur OWASP Python

| Mesure | CodeQL | Fusion | Écart |
|---|---:|---:|---:|
| Vrais positifs | 114 | 147 | +33 |
| Faux positifs | 150 | 193 | +43 |
| Rappel | 25,22 % | 32,52 % | +7,30 points |
| Précision | 43,18 % | 43,24 % | +0,06 point |
| F1 | 31,84 % | 37,12 % | +5,28 points |

Sur ces 1 230 cas, la fusion augmente le rappel et le nombre de fausses alertes à examiner. Le coût réel dépend du temps de triage. Sur les 766 fichiers Juliet sélectionnés, la fusion conserve le F1 de Semgrep. La précision de CodeQL y est indéfinie (N/A), car TP + FP = 0 selon le protocole de score. Les 17 alertes brutes ne correspondent pas au CWE attendu.

Les résumés des mesures historiques sont dans `examples/published-results/`. Ils proviennent des rapports documentés et ne constituent pas une nouvelle exécution.

## Questions possibles

**Pourquoi fusionner les analyseurs ?** Ils ont des règles et des forces différentes. Sur Benchmark, la fusion a trouvé 33 cas positifs supplémentaires par rapport à CodeQL, mais elle a aussi ajouté des faux positifs.

**Que signifie “confiance élevée” ?** C'est un indicateur exigeant : plusieurs outils, sévérité et CWE concordants, empreinte partagée et traces source/sink disponibles. Un désaccord de sévérité la plafonne à MEDIUM; des preuves manquantes, CWE incompatibles ou confiance source faible/inconnue peuvent la faire passer à LOW. Ce n'est pas une probabilité ni une preuve d'exploitabilité; toute alerte reste à confirmer par une personne.

**Où se trouve la partie IA ?** Les quatre rôles ont chacun une mission et des actions contrôlées. Avec autorisation, le modèle partagé choisit leurs actions de revue et reçoit les observations des rôles précédents. Le réexamen est limité à un retour. Le verdict chiffré reste reproductible. L’avis textuel sur la fiche est une fonction supplémentaire.

**Pourquoi ce modèle ?** Le projet réutilise un seul modèle configurable via `GROQ_MODEL` pour les quatre rôles, avec des choix JSON courts et vérifiés. Les limites du compte s’appliquent. Les décisions du modèle peuvent varier entre deux exécutions.

**Pourquoi garder le niveau de sévérité maximal ?** Pour éviter qu'un outil fasse disparaître un signal plus grave. Les résultats discordants restent visibles et doivent être examinés.

**Pourquoi CodeQL a-t-il un score nul sur le sous-ensemble Juliet ?** Le score exige une correspondance entre le CWE attendu du fichier et le CWE du résultat. CodeQL a émis des alertes sur certains fichiers, mais elles concernaient d'autres CWE que ceux ciblés par ces cas.

**Le rapport prouve-t-il une conformité ASVS ?** Non. Il propose des références candidates vérifiées, directes ou contextuelles (notamment pour path traversal, injections, XXE, désérialisation, SSRF et certains cas d'authentification). Elles demandent une validation humaine. Les faiblesses crypto génériques et l'authentification générique ne reçoivent pas de référence inventée. La conformité requiert une évaluation plus large que SAST.

**Pourquoi la fusion augmente-t-elle aussi les faux positifs ?** Elle ajoute des constats trouvés par l'un ou l'autre analyseur. Sur cette exécution Benchmark, le rappel passe de 25,22 % pour CodeQL à 32,52 % en fusion, mais les faux positifs passent de 150 à 193. La valeur de la fusion dépend du coût du triage.

**Que se passe-t-il si un outil échoue ?** Son statut, opération (scan/import), version, durée, code de sortie et diagnostic sont présents dans les rapports JSON et Markdown. L'échec ne devient pas un score sans vulnérabilité et le CLI retourne un code d'erreur.

**Pourquoi Juliet n'est-il pas évalué en entier ?** Le prototype sait maintenant inventorier `bad()`/`good*()` dans un même fichier et comparer les alertes à leur ligne et CWE. Les analyses réalisées ici restent limitées au sous-ensemble explicitement étiqueté; scanner puis scorer toute la suite prendrait davantage de temps et devrait être présenté séparément.
