# Notes courtes pour présenter le projet

## Présentation en 90 secondes

« Mon projet est coordonné par un orchestrateur Python qui enchaîne quatre agents spécialisés déterministes. Le Lanceur-Analyseurs exécute Semgrep et CodeQL en parallèle ou importe leurs rapports; le Déduplicateur rapproche prudemment les constats avec empreintes, chemins, CWE et lignes; l'Évaluateur-Sévérité conserve le niveau maximal et trace les désaccords; le Rédacteur-ASVS ajoute des exigences candidates versionnées. Les sorties Markdown et JSON gardent les preuves, versions et erreurs d'exécution. Une alerte reste à confirmer par un analyste.

J'ai évalué les outils sur OWASP Benchmark Python. La fusion obtient un F1 de 37,12 %, contre 31,84 % pour CodeQL seul et 20,53 % pour Semgrep seul. Elle augmente le rappel à 32,52 %, avec 193 faux positifs : elle capte plus de cas, mais demande davantage de triage. Sur un sous-ensemble explicitement étiqueté de Juliet Java, Semgrep a détecté 82 cas positifs sur 750 et CodeQL n'a pas produit d'alerte avec le CWE attendu dans cette sélection. Cette mesure Juliet est limitée aux fichiers `_bad`/`_good`, pas à toute la suite.

« J'ai aussi ajouté un agent IA de triage facultatif via Groq. Quand l'utilisateur clique sur le bouton, il reçoit les métadonnées d'un seul constat, puis renvoie une explication structurée et des vérifications suggérées. Il ne reçoit pas le code source et ne change pas l'arbitrage déterministe. Une seule requête est faite par clic avec une sortie plafonnée à 800 tokens. Si la clé API n'est pas configurée, le reste du prototype continue de fonctionner.

Le système ne certifie pas une application conforme à ASVS : les références sont des pistes de revue, et les benchmarks synthétiques ne prédisent pas exactement le résultat sur un projet réel. L'évaluateur Juliet sait repérer des variantes `bad()` et `good*()` dans un même fichier; les chiffres présentés restent ceux du sous-ensemble analysé, pas une analyse exhaustive des 46 793 fichiers du corpus local. »

**État du test API Groq :** l'intégration est testée avec des réponses simulées. Aucun appel réel Groq n'a été envoyé; ne pas la présenter comme validée tant qu'un test depuis le compte utilisateur ne réussit pas. Le compte doit rester sur le palier gratuit pour éviter tout frais; les limites gratuites s'appliquent.

## Démonstration locale

Pour une démonstration courte qui ne dépend pas du réseau ni des outils installés :

```powershell
python -m sast_audit.cli demo --out build/demo
```

Ouvrir ensuite `build/demo/report.md`. Préciser que cette commande utilise des constats d'exemple. En option, l'interface graphique se lance avec `python -m streamlit run app.py`; elle démarre sur la même démonstration et peut importer les rapports d'analyseurs. Les résultats réels de référence et les commandes complètes se trouvent dans [RESULTATS_BENCHMARK.md](RESULTATS_BENCHMARK.md) et [RESULTATS_JULIET.md](RESULTATS_JULIET.md).

Pour présenter l'agent IA, ajouter `GROQ_API_KEY` dans le fichier `.env` à la racine avant le lancement, puis sélectionner un constat et cliquer sur **Demander l'avis de l'agent IA**. Ne pas montrer ni envoyer la clé API. Garder le compte Groq sur le palier gratuit; l'application n'ajoute aucun paiement.

## Questions possibles

**Pourquoi fusionner les analyseurs ?** Ils ont des règles et des forces différentes. Sur Benchmark, la fusion a trouvé 33 cas positifs supplémentaires par rapport à CodeQL, mais elle a aussi ajouté des faux positifs.

**Que signifie “confiance élevée” ?** C'est un indicateur exigeant : plusieurs outils, sévérité et CWE concordants, empreinte partagée et traces source/sink disponibles. Un désaccord de sévérité la plafonne à MEDIUM; des preuves manquantes, CWE incompatibles ou confiance source faible/inconnue peuvent la faire passer à LOW. Ce n'est pas une probabilité ni une preuve d'exploitabilité; toute alerte reste à confirmer par une personne.

**Où se trouve la partie IA ?** Les quatre étapes d'arbitrage de base sont déterministes pour garder un résultat stable. Un réviseur Groq optionnel commente un constat choisi et propose une liste de vérifications. Il ne remplace pas les règles ni l'analyste.

**Pourquoi ce modèle ?** `openai/gpt-oss-20b` est configurable via `GROQ_MODEL`. L'application demande une réponse JSON en mode objet et valide elle-même les champs requis. L'API reste facultative et dépend des limites du compte. Une requête minimale a été validée depuis PowerShell; la revue complète doit aussi être essayée depuis l'interface.

**Pourquoi garder le niveau de sévérité maximal ?** Pour éviter qu'un outil fasse disparaître un signal plus grave. Les résultats discordants restent visibles et doivent être examinés.

**Pourquoi CodeQL a-t-il un score nul sur le sous-ensemble Juliet ?** Le score exige une correspondance entre le CWE attendu du fichier et le CWE du résultat. CodeQL a émis des alertes sur certains fichiers, mais elles concernaient d'autres CWE que ceux ciblés par ces cas.

**Le rapport prouve-t-il une conformité ASVS ?** Non. Il propose des références candidates vérifiées, directes ou contextuelles (notamment pour path traversal, injections, XXE, désérialisation, SSRF et certains cas d'authentification). Elles demandent une validation humaine. Les faiblesses crypto génériques et l'authentification générique ne reçoivent pas de référence inventée. La conformité requiert une évaluation plus large que SAST.

**Pourquoi la fusion augmente-t-elle aussi les faux positifs ?** Elle ajoute des constats trouvés par l'un ou l'autre analyseur. Sur cette exécution Benchmark, le rappel passe de 25,22 % pour CodeQL à 32,52 % en fusion, mais les faux positifs passent de 150 à 193. La valeur de la fusion dépend du coût du triage.

**Que se passe-t-il si un outil échoue ?** Son statut, opération (scan/import), version, durée, code de sortie et diagnostic sont présents dans les rapports JSON et Markdown. L'échec ne devient pas un score sans vulnérabilité et le CLI retourne un code d'erreur.

**Pourquoi Juliet n'est-il pas évalué en entier ?** Le prototype sait maintenant inventorier `bad()`/`good*()` dans un même fichier et comparer les alertes à leur ligne et CWE. Les analyses réalisées ici restent limitées au sous-ensemble explicitement étiqueté; scanner puis scorer toute la suite prendrait davantage de temps et devrait être présenté séparément.
