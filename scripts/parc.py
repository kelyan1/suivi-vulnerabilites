"""Simule le parc de la banque fictive : 6 équipes, 200 serveurs et les failles relevées dessus.

Le hasard est calculé à partir du nom du serveur et de la faille. Relancer le script
le lendemain redonne donc exactement le même passé : seules les nouveautés s'ajoutent.
"""
import hashlib
from datetime import date, timedelta
from statistics import NormalDist

import pandas as pd

import config

NOMBRE_SERVEURS = 200

# rythme : 1 = correction au rythme moyen, plus petit = plus rapide, plus grand = plus lent.
EQUIPES = [
    {"id_equipe": "E1", "equipe": "Paiements", "prefixe": "PAI", "criticite": 4, "rythme": 0.70},
    {"id_equipe": "E2", "equipe": "Banque en ligne", "prefixe": "BEL", "criticite": 4, "rythme": 0.85},
    {"id_equipe": "E3", "equipe": "Infrastructure", "prefixe": "INF", "criticite": 3, "rythme": 1.00},
    {"id_equipe": "E4", "equipe": "Crédits", "prefixe": "CRE", "criticite": 3, "rythme": 1.25},
    {"id_equipe": "E5", "equipe": "Conformité", "prefixe": "CNF", "criticite": 2, "rythme": 1.10},
    {"id_equipe": "E6", "equipe": "Ressources humaines", "prefixe": "RHU", "criticite": 2, "rythme": 1.50},
]
SYSTEMES = [("Windows Server 2022", 0.35), ("Windows Server 2019", 0.20), ("Red Hat Enterprise Linux", 0.45)]
LOGICIELS_WINDOWS = [("SQL Server 2022", 0.35), ("SharePoint Server", 0.15), ("Aucun", 0.50)]
LOGICIELS_LINUX = [("Oracle Database", 0.25), ("PostgreSQL", 0.25), ("Apache Tomcat", 0.30), ("Aucun", 0.20)]
ENVIRONNEMENTS = [("Production", 0.60), ("Recette", 0.25), ("Développement", 0.15)]


def hasard(*elements):
    """Nombre entre 0 et 1, toujours identique pour les mêmes éléments."""
    empreinte = hashlib.sha256("|".join(map(str, elements)).encode()).digest()
    return (int.from_bytes(empreinte[:8], "big") + 1) / (2**64 + 2)


def choisir(options, tirage):
    """Choisit une option selon son poids."""
    cumul = 0
    for nom, poids in options:
        cumul += poids
        if tirage < cumul:
            return nom
    return options[-1][0]


def creer_equipes():
    return pd.DataFrame(EQUIPES)[["id_equipe", "equipe"]]


def creer_serveurs():
    lignes = []
    for numero in range(1, NOMBRE_SERVEURS + 1):
        ident = f"SRV-{numero:03d}"
        equipe = EQUIPES[numero % len(EQUIPES)]
        environnement = choisir(ENVIRONNEMENTS, hasard(ident, "environnement"))
        systeme = choisir(SYSTEMES, hasard(ident, "systeme"))
        logiciels = LOGICIELS_LINUX if systeme.startswith("Red Hat") else LOGICIELS_WINDOWS
        production = environnement == "Production"
        part_exposee = 0.40 if equipe["equipe"] == "Banque en ligne" else 0.10
        lignes.append({
            "id_serveur": ident,
            "serveur": f"{equipe['prefixe']}-{environnement[:3].upper().replace('É', 'E')}-{numero:03d}",
            "id_equipe": equipe["id_equipe"],
            "environnement": environnement,
            "systeme": systeme,
            "logiciel": choisir(logiciels, hasard(ident, "logiciel")),
            "criticite": equipe["criticite"] if production else 1,
            "expose_internet": "Oui" if production and hasard(ident, "internet") < part_exposee else "Non",
        })
    return pd.DataFrame(lignes)


def facteur_retard(tirage):
    """Part du délai autorisé réellement consommée : 70 % en général, parfois bien plus."""
    return 0.70 * 2.718281828 ** (0.6 * NormalDist().inv_cdf(tirage))


def gravite(cvss):
    return "Critique" if cvss >= 9 else "Élevée" if cvss >= config.CVSS_MINIMUM else "Moyenne"


def date_de_recherche(faille, tirage, part):
    """Date à partir de laquelle la faille est cherchée sur ce serveur, ou None s'il n'est pas touché."""
    exploitee = isinstance(faille["date_ajout_kev"], str)
    if tirage <= part and faille["cvss"] >= config.CVSS_MINIMUM:
        return date.fromisoformat(faille["date_publication"])
    if exploitee and tirage <= max(part, config.PART_SERVEURS_KEV):
        return date.fromisoformat(faille["date_ajout_kev"])
    return None


def creer_constats(serveurs, failles, arrete):
    """Une ligne par faille relevée sur un serveur, avec ses dates de détection et de correction."""
    rythmes = {e["id_equipe"]: e["rythme"] for e in EQUIPES}
    par_produit = {p: [] for p in config.PRODUITS}
    for faille in failles.to_dict("records"):
        for produit in faille["produits"].split(";"):
            par_produit[produit].append(faille)

    lignes = {}
    for serveur in serveurs.to_dict("records"):
        for produit in (serveur["systeme"], serveur["logiciel"]):
            for faille in par_produit.get(produit, []):
                cle = (serveur["id_serveur"], faille["cve_id"])
                depart = date_de_recherche(faille, hasard(*cle, "touche"), config.PRODUITS[produit]["part"])
                if cle in lignes or depart is None:
                    continue
                detection = depart + timedelta(days=1 + int(7 * hasard(*cle, "scan")))
                if detection > arrete:
                    continue
                rythme = rythmes[serveur["id_equipe"]]
                delai = config.DELAIS[gravite(faille["cvss"])]
                correction = detection + timedelta(days=1 + int(delai * rythme * facteur_retard(hasard(*cle, "correction"))))
                if isinstance(faille["date_ajout_kev"], str):
                    # Une faille exploitée passe en urgence à partir de son ajout au catalogue KEV.
                    alerte = max(detection, date.fromisoformat(faille["date_ajout_kev"]))
                    urgence = alerte + timedelta(days=1 + int(config.DELAIS["KEV"] * rythme * facteur_retard(hasard(*cle, "urgence"))))
                    correction = min(correction, urgence)
                lignes[cle] = {
                    "id_constat": f"{cle[0]}_{cle[1]}",
                    "id_serveur": cle[0],
                    "cve_id": cle[1],
                    "date_detection": detection.isoformat(),
                    "date_correction": correction.isoformat() if correction <= arrete else None,
                }
    return pd.DataFrame(lignes.values())
