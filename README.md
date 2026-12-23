# Suivi des vulnérabilités d'une banque fictive

Une banque découvre chaque semaine de nouvelles failles sur ses serveurs, et elle ne peut pas tout corriger en même temps. J'ai construit ce tableau de bord Power BI pour répondre à trois questions. Quelles failles faut-il corriger en premier ? Quelles équipes ont besoin d'aide ? Peut-on se fier aux chiffres ?

Au 23 décembre 2026, le rapport suit 4 597 failles ouvertes. Seulement 51 sont vraiment prioritaires, et elles se trouvent sur 49 serveurs.

![Page de synthèse](docs/captures/1-synthese.png)

## Ce qui est réel et ce qui est simulé

Les failles sont réelles. Leur gravité vient du [NVD](https://nvd.nist.gov/), leur probabilité d'exploitation vient d'[EPSS](https://www.first.org/epss/) et la liste de celles déjà utilisées par des attaquants vient du [catalogue KEV de la CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

La banque n'existe pas. Les 200 serveurs, les 6 équipes, les dates de détection et les dates de correction sont simulés. Les résultats par équipe ne décrivent donc aucune organisation réelle.

## Les quatre pages

La page Synthèse donne la situation du jour et trois actions à lancer, dont le texte se met à jour avec les données.

La page Priorisation classe les failles ouvertes avec un score sur 100. Il combine la gravité, la probabilité d'exploitation, l'exploitation avérée, la criticité du serveur et son exposition à internet.

![Page de priorisation](docs/captures/2-priorisation.png)

La page Suivi des équipes compare les retards, les délais de correction et le rythme de travail.

![Page de suivi des équipes](docs/captures/3-equipes.png)

La page Qualité montre le résultat des 12 contrôles lancés avant chaque mise à jour.

![Page de qualité des données](docs/captures/4-qualite.png)

## Comment ça marche

Chaque jour, GitHub Actions lance un script Python qui récupère les nouveautés des trois sources, complète le parc simulé, vérifie les données et enregistre des fichiers CSV dans ce dépôt. Power BI lit ensuite ces fichiers.

Si une source est en panne, les données de la veille sont conservées et une alerte apparaît dans le rapport. Si une ligne est en double ou si deux tables ne correspondent plus, rien n'est publié.

Le modèle Power BI relie 5 tables autour des constats, c'est-à-dire des failles relevées sur chaque serveur. Deux autres tables servent au contrôle de la qualité.

```mermaid
erDiagram
    EQUIPES ||--o{ SERVEURS : gere
    SERVEURS ||--o{ CONSTATS : porte
    FAILLES ||--o{ CONSTATS : concerne
    CALENDRIER ||--o{ CONSTATS : date
```

Les indicateurs sont calculés en DAX, puis recalculés séparément en Python. Le rapport affiche l'écart entre les deux, qui doit rester à zéro. Leur définition et leurs limites sont dans le [dictionnaire des indicateurs](docs/dictionnaire-indicateurs.md).

## Ce que j'ai appris en route

Au départ, je ne gardais que les failles notées 7 ou plus sur 10. En regardant les résultats, j'ai vu que ce filtre écartait quatre failles moins bien notées mais déjà exploitées par des attaquants, dont une notée 4,3. Je les ai réintégrées. La note de gravité seule ne suffit pas pour décider quoi corriger.

## Lancer le projet

```bash
pip install -r requirements.txt
python -m unittest discover tests
python scripts/pipeline.py
```

Pour ouvrir le rapport, téléchargez `powerbi/SuiviVulnerabilites.pbix`, puis ouvrez-le avec Power BI Desktop ou importez-le sur app.powerbi.com. Cliquez sur Actualiser pour charger les données du jour, et choisissez l'accès anonyme si Power BI le demande.

Le même rapport existe en fichiers texte (`SuiviVulnerabilites.pbip` et ses deux dossiers), ce qui permet de suivre chaque changement dans GitHub.

## Limites

Le barème du score est un choix personnel qu'une vraie équipe devrait valider. Le parc simulé ne tient pas compte des versions exactes des logiciels. Le suivi commence au 1er janvier 2026, donc les failles plus anciennes n'y figurent pas.

J'ai utilisé une IA pour m'aider à écrire le code.
