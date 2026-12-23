"""Réglages du projet, regroupés ici pour être faciles à relire et à changer."""
from pathlib import Path

DOSSIER_DATA = Path(__file__).resolve().parent.parent / "data"

# Le suivi commence le 1er janvier 2026 : les failles publiées avant sont hors périmètre.
DEBUT_SUIVI = "2026-01-01"

# On suit les failles élevées ou critiques (CVSS de 7 à 10), et toutes celles du
# catalogue KEV même si leur note est plus basse, puisqu'elles sont déjà exploitées.
CVSS_MINIMUM = 7.0

# Quand une faille entre au catalogue KEV, la banque la recherche sur tout son parc
# et la trouve sur une plus grande part des serveurs concernés.
PART_SERVEURS_KEV = 0.30

# Délais de correction de la banque fictive, en jours.
DELAIS = {"KEV": 14, "Critique": 30, "Élevée": 60, "Moyenne": 60}

# Score de priorité sur 100 : nombre de points maximum par critère.
POINTS = {"gravite": 30, "probabilite": 25, "exploitation": 25, "criticite": 15, "exposition": 5}
SEUIL_PRIORITAIRE = 60

# Produits du parc fictif. La clé est le nom affiché, "cpe" l'identifiant officiel
# du NVD, "part" la proportion de serveurs touchés quand une faille sort.
PRODUITS = {
    "Windows Server 2022": {"cpe": "cpe:2.3:o:microsoft:windows_server_2022", "part": 0.04},
    "Windows Server 2019": {"cpe": "cpe:2.3:o:microsoft:windows_server_2019", "part": 0.04},
    "Red Hat Enterprise Linux": {"cpe": "cpe:2.3:o:redhat:enterprise_linux", "part": 0.10},
    "SQL Server 2022": {"cpe": "cpe:2.3:a:microsoft:sql_server_2022", "part": 0.10},
    "Oracle Database": {"cpe": "cpe:2.3:a:oracle:database_server", "part": 0.35},
    "PostgreSQL": {"cpe": "cpe:2.3:a:postgresql:postgresql", "part": 0.35},
    "Apache Tomcat": {"cpe": "cpe:2.3:a:apache:tomcat", "part": 0.35},
    "SharePoint Server": {"cpe": "cpe:2.3:a:microsoft:sharepoint_server", "part": 0.35},
}

URL_KEV = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
URL_EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
URL_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Sans clé, le NVD accepte 5 requêtes par tranche de 30 secondes.
PAUSE_NVD = 6.5
