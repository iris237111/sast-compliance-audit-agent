# Héberger Prisme avec un code par e-mail

L’application Streamlit hébergée accepte toute personne qui valide son adresse auprès de WorkOS. Aucune invitation individuelle n’est nécessaire. Une personne qui possède le lien et une boîte e-mail peut donc accéder à la démonstration. Le dépôt GitHub reste indépendant de cette vérification.

## 1. Préparer WorkOS

1. Ouvrir le [tableau de bord WorkOS](https://dashboard.workos.com/). Utiliser un environnement dédié à Prisme.
2. Dans **Authentication**, activer [Magic Auth](https://workos.com/docs/authkit/magic-auth). Autoriser les inscriptions sans invitation. Conserver l’envoi des e-mails par WorkOS.
3. Repérer le **Client ID** et la **clé API** du même environnement. Garder ces valeurs privées. Ne pas les mettre dans Git, une capture ou un message.

Les courriels d’un environnement de test peuvent porter la mention `[STAGING]`. Vérifier les indésirables et les limites de distribution indiquées dans la [documentation WorkOS](https://workos.com/docs/email).

## 2. Publier la bonne entrée

Dans [Streamlit Community Cloud](https://share.streamlit.io/), connecter le compte GitHub du propriétaire, puis choisir **Create app** et le déploiement depuis GitHub.

| Champ | Valeur |
| --- | --- |
| Repository | `iris237111/sast-compliance-audit-agent` |
| Branch | `codex/prisme-cloud` |
| Main file path | `streamlit_app.py` |
| App URL souhaitée | `prisme-sast` si disponible |

Ouvrir **Advanced settings → Secrets**. Remplacer les deux valeurs entre guillemets par celles de WorkOS. Les paramètres ci-dessous sont des exemples.

```toml
[workos]
client_id = "REMPLACER_PAR_LE_CLIENT_ID"
api_key = "REMPLACER_PAR_LA_CLE_API"
groq_emails = []
```

Choisir **Deploy**. Streamlit installe les dépendances depuis `requirements.txt`. L’adresse finale est celle confirmée dans le tableau de bord. Pour modifier les valeurs après la publication, utiliser **Settings → Secrets**.

La page de connexion doit être accessible aux visiteurs sans invitation Streamlit. Le contrôle par code se fait dans Prisme avant la création de l’audit et de la navigation. Si les paramètres WorkOS sont absents, seul un message de configuration est affiché. **Ne pas exposer `app.py` sur Internet.** Ce fichier permet de choisir des dossiers et d’exécuter les outils locaux.

## 3. Tester l’accès

1. Ouvrir l’adresse publiée dans une fenêtre privée. Vérifier que les constats et exports sont inaccessibles avant connexion.
2. Saisir sa propre adresse et cliquer sur **Recevoir mon code**. Utiliser le code à six chiffres reçu dans les dix minutes.
3. Vérifier les deux constats de la démo. Dans **Nouvelle analyse → Exécution archivée**, lancer le traitement des deux rapports archivés. Le résultat attendu est un constat SQL. Ce parcours ne lance aucun analyseur.
4. Télécharger le rapport, se déconnecter et vérifier que l’écran de connexion réapparaît. La session est limitée à une heure et une actualisation complète peut demander un nouveau code.
5. Vérifier le parcours avec une autre adresse que l’on contrôle avant la soutenance.

Prisme limite les tentatives d’envoi et de validation par adresse et par processus. Ces compteurs ne sont pas partagés entre serveurs et sont remis à zéro en cas de redémarrage. Pour une diffusion importante, surveiller les quotas et les contrôles d’abus du fournisseur. Les fichiers importés sont envoyés au serveur. Utiliser uniquement des exemples et des rapports anonymisés.

## 4. Activer Groq uniquement pour certaines adresses

Cette étape est facultative. Pour préserver le quota, laisser la clé absente par défaut. Pour activer la revue assistée, placer `GROQ_API_KEY` au début du champ **Secrets**, avant la section `[workos]`. Dans cette section, remplacer la liste vide par les seules adresses autorisées, par exemple `groq_emails = ["responsable@example.org"]`. Une personne connectée avec une autre adresse conserve la revue déterministe. L’appel à Groq exige toujours une action explicite.

## Exécution locale

Pour conserver le scan Semgrep et CodeQL local, utiliser `python -m streamlit run app.py`. Pour vérifier l’entrée hébergée sur le PC, utiliser `python -m streamlit run streamlit_app.py --server.address 127.0.0.1 --server.port 8518`. Les paramètres WorkOS locaux éventuels vont dans `.streamlit/secrets.toml`, ignoré par Git. Les tests `python -m pytest tests/test_hosted.py -q` utilisent des réponses simulées et ne déclenchent aucun envoi d’e-mail.
