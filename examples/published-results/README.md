# Résumés des évaluations historiques

Les fichiers JSON reprennent les matrices de confusion de `RESULTATS_BENCHMARK.md` et `RESULTATS_JULIET.md`. Ils permettent de consulter les comptes et les scores depuis Git et depuis l’interface sans disposer du dossier `build/`.

Les versions, références du corpus et empreintes sont celles consignées dans les documents sources. La date d’exécution est inconnue et vaut `null`. Les scores sont calculés à partir des comptes documentés. Ces résumés ne constituent pas de nouvelles exécutions ni des preuves brutes des analyses.

Pour Juliet, `precision_defined: false` indique que TP + FP vaut zéro. La valeur numérique 0 de `precision` est conservée pour la compatibilité des anciens rapports. L’interface et les nouveaux rapports Markdown affichent N/A dans ce cas.

Les sorties brutes du petit exemple réel et les fixtures simulées sont disponibles séparément dans `examples/reproducible-evaluation/results/`.
