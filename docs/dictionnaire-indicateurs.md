# Dictionnaire des indicateurs

Ce document décrit les 8 indicateurs du rapport. Pour chacun, il donne la question à laquelle il répond, sa règle de calcul et ses limites. Toutes les valeurs sont calculées à la date d'arrêté affichée en haut de chaque page.

## Vocabulaire

Un **constat** est une faille relevée sur un serveur. Si la même faille touche 10 serveurs, elle compte pour 10 constats. Les indicateurs comptent des constats, parce que chaque serveur doit être corrigé.

L'**échéance** est la date limite de correction. Elle tombe 30 jours après la détection pour une faille critique (CVSS de 9 à 10) et 60 jours après pour les autres. Si la faille est au catalogue CISA KEV, elle doit être corrigée 14 jours après la détection ou après son ajout au catalogue, selon la plus récente des deux dates. Quand les deux règles s'appliquent, on garde l'échéance la plus proche.

Une faille est **ouverte** tant qu'elle n'a pas de date de correction, et **en retard** si elle est ouverte après son échéance.

## Les 8 indicateurs

| Indicateur | Question posée | Règle de calcul | Limite à connaître |
|---|---|---|---|
| Failles ouvertes | Combien reste-t-il à corriger ? | Nombre de constats sans date de correction | Un grand nombre n'est pas forcément grave, il faut regarder la priorité |
| Failles en retard | Combien ont dépassé leur échéance ? | Constats ouverts dont l'échéance est passée | Ne dit pas depuis combien de temps |
| Taux de respect des délais | Tient-on les délais promis ? | Corrigées à temps, divisées par corrigées plus ouvertes en retard | Les failles ouvertes encore dans les temps ne comptent pas, leur issue n'est pas connue |
| Délai moyen de correction | En combien de temps corrige-t-on ? | Moyenne des jours entre détection et correction | Ignore les failles encore ouvertes, donc paraît meilleur qu'en réalité quand le retard s'accumule |
| Failles exploitées ouvertes | Quelles failles servent déjà à des attaques ? | Constats ouverts dont la faille est au catalogue CISA KEV | Le catalogue ne recense que les exploitations confirmées |
| Failles prioritaires | Par quoi commencer ? | Constats ouverts avec un score d'au moins 60 | Dépend du barème choisi, voir plus bas |
| Serveurs à traiter | Combien de serveurs sont concernés ? | Serveurs distincts avec au moins une faille prioritaire ouverte | Un serveur compte une fois, même avec plusieurs failles |
| Corrigées sur 30 jours | L'effort de correction tient-il ? | Constats corrigés dans les 30 jours avant la date d'arrêté | À comparer au nombre de failles détectées |

## Le score de priorité

| Critère | Points | Source |
|---|---|---|
| Gravité | jusqu'à 30 | Note CVSS du NVD, divisée par 10 |
| Probabilité d'exploitation dans les 30 jours | jusqu'à 25 | Score EPSS du FIRST |
| Exploitation avérée | 25 | Présence au catalogue CISA KEV |
| Criticité du serveur | jusqu'à 15 | Niveau de 1 à 4 dans le parc simulé |
| Exposition à internet | 5 | Parc simulé |

La priorité est haute à partir de 60, moyenne à partir de 40 et basse en dessous. Ce barème est un choix personnel, pas une norme. Dans une vraie équipe, il devrait être validé avec les responsables de la sécurité.

## Vérification de la qualité

Douze contrôles sont lancés avant chaque mise à jour. Ils portent sur la fraîcheur des sources, les informations manquantes, les doublons, la cohérence entre les tables et les variations de volume. Un doublon ou une incohérence bloque la publication. Une source trop ancienne déclenche une alerte visible dans le rapport.

Les indicateurs sont aussi recalculés en Python (`scripts/indicateurs.py`). La mesure « Écart avec Python » compare les deux résultats et doit rester à zéro.
