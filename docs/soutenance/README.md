# Prisme · Soutenance du projet 24

Le [guide illustré](Guide-Prisme.html) explique les six pages de l’application. La [fiche de soutenance](Soutenance.html) résume le parcours et les décisions des agents. Pour les consulter hors ligne, télécharger le dépôt, extraire l’archive et ouvrir ces deux fichiers dans un navigateur. Garder les fichiers JSON dans le même dossier que la fiche.

## Répétition du 27 décembre 2026

| Parcours | Résultat observé | Pièces disponibles |
| --- | --- | --- |
| Démonstration avec alertes simulées et appels réels à Groq | 3 alertes regroupées en 2 constats. Les quatre rôles ont accepté 5 décisions sur 5 requêtes et exécuté un contrôle local supplémentaire. | [Journal Markdown](groq.md) · [Données JSON](groq.json) |
| Scan réel du dossier `examples` avec les règles locales et CodeQL Python | Semgrep a signalé 3 alertes. CodeQL a terminé sans alerte. Les deux outils ont réussi en parallèle en 108,4 secondes au total. | [Rapport Markdown](scan-final.md) · [Données JSON](scan-final.json) |
| Reprise de CodeQL seul après un premier échec mémoire | CodeQL a analysé les 3 fichiers Python sur la base déjà créée. Le scan complet ci-dessus a ensuite été relancé avec un objectif mémoire de 2 048 Mo et un seul fil pour les exemples. | [SARIF de la reprise seule](codeql-reprise.sarif) |

La démo illustre le désaccord sur la sévérité d’une injection SQL. Le scan réel n’a produit aucun doublon entre outils. Les références ASVS restent des pistes à confirmer dans le code. Les [mesures historiques OWASP et Juliet](../../examples/published-results/README.md) relèvent d’évaluations distinctes.

Les copies publiées utilisent des chemins relatifs au dépôt et le repère `%TEMP%` pour le dossier temporaire Windows. Les comptes et les décisions sont conservés.

## Vérifications locales

La suite a donné **169 tests réussis** en 26,53 secondes avec Streamlit installé. Les tests automatisés simulent les appels réseau. La revue Groq et le scan réel présentés ici ont été réalisés séparément avec l’interface de test de Streamlit.

Depuis la racine du dépôt, dans PowerShell avec l’environnement Python préparé selon le [README](../../README.md), lancer les tests puis l’application.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m streamlit run app.py --server.port 8517
```

La démonstration locale reste disponible sans clé. Pour reproduire la revue collective, ouvrir **Injection SQL**, puis **Voir le journal des agents** et **Activer les quatre agents avec Groq**. Chaque nouvelle revue autorisée peut consommer jusqu’à cinq requêtes. Les décisions du modèle peuvent varier.
